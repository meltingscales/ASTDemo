/**
 * Taint Analyzer
 *
 * Walks the AST (produced by Acorn) and performs taint analysis:
 * 1. Identifies sources (where tainted data enters)
 * 2. Tracks propagation (how taint flows through the program)
 * 3. Detects sinks (dangerous operations receiving tainted data)
 */

class TaintAnalyzer {
  constructor() {
    // Map of variable name -> taint info
    this.taintedVars = new Map();

    // Detected vulnerabilities
    this.vulnerabilities = [];

    // Annotated AST nodes (for visualization)
    this.nodeAnnotations = new Map();
  }

  /**
   * Main entry point - analyze an AST
   */
  analyze(ast) {
    // Reset state
    this.taintedVars.clear();
    this.vulnerabilities = [];
    this.nodeAnnotations.clear();

    // Walk the AST
    this.visit(ast);

    return {
      vulnerabilities: this.vulnerabilities,
      taintedVars: Object.fromEntries(this.taintedVars),
      annotations: this.nodeAnnotations
    };
  }

  /**
   * Visit any AST node (dispatcher)
   */
  visit(node, parent = null) {
    if (!node) return null;

    // Store parent reference for path building
    node._parent = parent;

    // Initialize annotation
    this.nodeAnnotations.set(node, {
      tainted: false,
      isSource: false,
      isSink: false,
      isVulnerable: false,
      taintSource: null
    });

    // Dispatch based on node type
    switch (node.type) {
      case 'Program':
        return this.visitProgram(node);
      case 'VariableDeclaration':
        return this.visitVariableDeclaration(node);
      case 'VariableDeclarator':
        return this.visitVariableDeclarator(node);
      case 'AssignmentExpression':
        return this.visitAssignment(node);
      case 'CallExpression':
        return this.visitCall(node);
      case 'MemberExpression':
        return this.visitMember(node);
      case 'Identifier':
        return this.visitIdentifier(node);
      case 'BinaryExpression':
        return this.visitBinaryExpression(node);
      case 'TemplateLiteral':
        return this.visitTemplateLiteral(node);
      case 'ExpressionStatement':
        return this.visit(node.expression, node);
      case 'IfStatement':
        return this.visitIfStatement(node);
      case 'WhileStatement':
      case 'ForStatement':
      case 'ForInStatement':
      case 'ForOfStatement':
        return this.visitLoop(node);
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
        return this.visitFunction(node);
      case 'ReturnStatement':
        return this.visitReturn(node);
      case 'BlockStatement':
        return this.visitBlock(node);
      case 'Literal':
        return { tainted: false }; // Literals are never tainted
      default:
        // Visit children of unknown nodes
        this.visitChildren(node);
        return { tainted: false };
    }
  }

  /**
   * Visit all children of a node
   */
  visitChildren(node) {
    for (const key of Object.keys(node)) {
      if (key === '_parent') continue;
      const child = node[key];
      if (child && typeof child === 'object') {
        if (Array.isArray(child)) {
          child.forEach(c => {
            if (c && typeof c === 'object' && c.type) {
              this.visit(c, node);
            }
          });
        } else if (child.type) {
          this.visit(child, node);
        }
      }
    }
  }

  /**
   * Visit Program (root node)
   */
  visitProgram(node) {
    node.body.forEach(stmt => this.visit(stmt, node));
    return { tainted: false };
  }

  /**
   * Visit VariableDeclaration (const x = ..., let y = ..., var z = ...)
   */
  visitVariableDeclaration(node) {
    node.declarations.forEach(decl => this.visit(decl, node));
    return { tainted: false };
  }

  /**
   * Visit VariableDeclarator (x = value part)
   */
  visitVariableDeclarator(node) {
    if (!node.init) return { tainted: false };

    const varName = node.id.name;
    const initResult = this.visit(node.init, node);

    if (initResult && initResult.tainted) {
      this.markTainted(varName, initResult.source, initResult.path);
      this.annotate(node, { tainted: true, taintSource: initResult.source });
    }

    return initResult;
  }

  /**
   * Visit AssignmentExpression (x = value)
   */
  visitAssignment(node) {
    const rightResult = this.visit(node.right, node);

    if (node.left.type === 'Identifier') {
      const varName = node.left.name;

      if (rightResult && rightResult.tainted) {
        this.markTainted(varName, rightResult.source, rightResult.path);
        this.annotate(node, { tainted: true, taintSource: rightResult.source });
      } else {
        // Assignment of clean value removes taint
        this.taintedVars.delete(varName);
      }
    } else if (node.left.type === 'MemberExpression') {
      // Handle property assignment (obj.prop = value)
      this.visit(node.left, node);

      // Check if assigning to dangerous property
      const propName = this.getMemberName(node.left);
      const sinkInfo = TaintRules.isSink(propName);

      if (sinkInfo && rightResult && rightResult.tainted) {
        this.reportVulnerability(node, sinkInfo, rightResult);
      }
    }

    return rightResult;
  }

  /**
   * Visit CallExpression (func(args))
   */
  visitCall(node) {
    const callName = this.getCallName(node);

    // Check if this call is a taint source
    const sourceInfo = TaintRules.isSource(callName);
    if (sourceInfo) {
      this.annotate(node, { isSource: true, tainted: true });
      return {
        tainted: true,
        source: sourceInfo.type,
        path: callName
      };
    }

    // Check if this is a sanitizer
    const sanitizerInfo = TaintRules.isSanitizer(callName);
    if (sanitizerInfo) {
      // Sanitizers remove taint
      this.visit(node.callee, node);
      node.arguments.forEach(arg => this.visit(arg, node));
      return { tainted: false };
    }

    // Visit arguments and check for tainted data
    let argTainted = false;
    let taintInfo = null;

    node.arguments.forEach(arg => {
      const result = this.visit(arg, node);
      if (result && result.tainted) {
        argTainted = true;
        taintInfo = result;
      }
    });

    // Check if this call is a sink
    const sinkInfo = TaintRules.isSink(callName);
    if (sinkInfo) {
      this.annotate(node, { isSink: true });

      if (argTainted) {
        this.reportVulnerability(node, sinkInfo, taintInfo);
        this.annotate(node, { isVulnerable: true, tainted: true });
      }
    }

    // Visit callee
    this.visit(node.callee, node);

    // Propagate taint through function calls (conservative)
    if (argTainted) {
      return {
        tainted: true,
        source: taintInfo.source,
        path: taintInfo.path + ' -> ' + callName
      };
    }

    return { tainted: false };
  }

  /**
   * Visit MemberExpression (obj.prop or obj[prop])
   */
  visitMember(node) {
    const memberName = this.getMemberName(node);

    // Check if this member access is a source
    const sourceInfo = TaintRules.isSource(memberName);
    if (sourceInfo) {
      this.annotate(node, { isSource: true, tainted: true });
      return {
        tainted: true,
        source: sourceInfo.type,
        path: memberName
      };
    }

    // Check if accessing a tainted object's property
    const objResult = this.visit(node.object, node);
    if (objResult && objResult.tainted) {
      this.annotate(node, { tainted: true, taintSource: objResult.source });
      return {
        tainted: true,
        source: objResult.source,
        path: objResult.path + '.' + (node.property.name || node.property.value)
      };
    }

    return { tainted: false };
  }

  /**
   * Visit Identifier (variable reference)
   */
  visitIdentifier(node) {
    const taint = this.taintedVars.get(node.name);
    if (taint) {
      this.annotate(node, { tainted: true, taintSource: taint.source });
      return {
        tainted: true,
        source: taint.source,
        path: taint.path
      };
    }
    return { tainted: false };
  }

  /**
   * Visit BinaryExpression (a + b, a == b, etc.)
   */
  visitBinaryExpression(node) {
    const leftResult = this.visit(node.left, node);
    const rightResult = this.visit(node.right, node);

    // Taint propagates through string concatenation
    if (node.operator === '+') {
      if ((leftResult && leftResult.tainted) || (rightResult && rightResult.tainted)) {
        const taintedSide = leftResult && leftResult.tainted ? leftResult : rightResult;
        this.annotate(node, { tainted: true, taintSource: taintedSide.source });
        return {
          tainted: true,
          source: taintedSide.source,
          path: taintedSide.path + ' -> concatenation'
        };
      }
    }

    return { tainted: false };
  }

  /**
   * Visit TemplateLiteral (`string ${expr}`)
   */
  visitTemplateLiteral(node) {
    let tainted = false;
    let taintInfo = null;

    node.expressions.forEach(expr => {
      const result = this.visit(expr, node);
      if (result && result.tainted) {
        tainted = true;
        taintInfo = result;
      }
    });

    if (tainted) {
      this.annotate(node, { tainted: true, taintSource: taintInfo.source });
      return {
        tainted: true,
        source: taintInfo.source,
        path: taintInfo.path + ' -> template literal'
      };
    }

    return { tainted: false };
  }

  /**
   * Visit IfStatement
   */
  visitIfStatement(node) {
    this.visit(node.test, node);
    this.visit(node.consequent, node);
    if (node.alternate) {
      this.visit(node.alternate, node);
    }
    return { tainted: false };
  }

  /**
   * Visit Loop statements
   */
  visitLoop(node) {
    // Visit loop parts
    if (node.init) this.visit(node.init, node);
    if (node.test) this.visit(node.test, node);
    if (node.update) this.visit(node.update, node);
    if (node.left) this.visit(node.left, node);
    if (node.right) this.visit(node.right, node);
    this.visit(node.body, node);
    return { tainted: false };
  }

  /**
   * Visit Function declarations/expressions
   */
  visitFunction(node) {
    // Visit function body (creates new scope in reality, but we simplify)
    if (node.body) {
      this.visit(node.body, node);
    }
    return { tainted: false };
  }

  /**
   * Visit ReturnStatement
   */
  visitReturn(node) {
    if (node.argument) {
      return this.visit(node.argument, node);
    }
    return { tainted: false };
  }

  /**
   * Visit BlockStatement
   */
  visitBlock(node) {
    node.body.forEach(stmt => this.visit(stmt, node));
    return { tainted: false };
  }

  // ============================================
  // Helper Methods
  // ============================================

  /**
   * Get the full name of a call expression (e.g., "child_process.exec")
   */
  getCallName(node) {
    if (node.callee.type === 'Identifier') {
      return node.callee.name;
    } else if (node.callee.type === 'MemberExpression') {
      return this.getMemberName(node.callee);
    }
    return '';
  }

  /**
   * Get the full name of a member expression (e.g., "process.argv")
   */
  getMemberName(node) {
    const parts = [];
    let current = node;

    while (current.type === 'MemberExpression') {
      if (current.property.type === 'Identifier') {
        parts.unshift(current.property.name);
      } else if (current.property.type === 'Literal') {
        parts.unshift(current.property.value);
      }
      current = current.object;
    }

    if (current.type === 'Identifier') {
      parts.unshift(current.name);
    }

    return parts.join('.');
  }

  /**
   * Mark a variable as tainted
   */
  markTainted(varName, source, path) {
    this.taintedVars.set(varName, { source, path: path || varName });
  }

  /**
   * Annotate an AST node with taint info (for visualization)
   */
  annotate(node, info) {
    const existing = this.nodeAnnotations.get(node) || {};
    this.nodeAnnotations.set(node, { ...existing, ...info });
  }

  /**
   * Report a vulnerability
   */
  reportVulnerability(node, sinkInfo, taintInfo) {
    const vuln = {
      type: sinkInfo.vulnType,
      severity: sinkInfo.severity,
      cwe: sinkInfo.cwe,
      sink: sinkInfo.pattern,
      source: taintInfo.source,
      path: taintInfo.path + ' -> ' + sinkInfo.pattern,
      description: sinkInfo.description,
      location: {
        start: node.start,
        end: node.end,
        line: node.loc ? node.loc.start.line : null
      },
      node: node
    };

    this.vulnerabilities.push(vuln);

    console.log(`[VULN] ${vuln.type}: ${vuln.path}`);
  }
}
