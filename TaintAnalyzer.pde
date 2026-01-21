// ===========================================
// Taint Analyzer for Mini-Python SAST
// ===========================================
// Performs taint analysis to detect security vulnerabilities
//
// Key Concepts:
// - SOURCE: Where untrusted data enters (e.g., input())
// - SINK: Dangerous operations (e.g., eval(), open())
// - TAINT: Marking data as potentially malicious
// - PROPAGATION: How taint spreads through operations

class TaintAnalyzer {
  // Track which variables are tainted
  HashMap<String, TaintInfo> taintedVars;

  // List of discovered vulnerabilities
  ArrayList<Vulnerability> vulnerabilities;

  // Taint sources (functions that return untrusted data)
  HashSet<String> sources;

  // Taint sinks (dangerous functions)
  HashSet<String> sinks;

  TaintAnalyzer() {
    taintedVars = new HashMap<String, TaintInfo>();
    vulnerabilities = new ArrayList<Vulnerability>();

    // Initialize sources
    sources = new HashSet<String>();
    sources.add("input");           // User input
    sources.add("raw_input");       // Python 2 style
    sources.add("sys.argv");        // Command line args
    sources.add("request.args");    // Web request params
    sources.add("request.form");    // Web form data

    // Initialize sinks
    sinks = new HashSet<String>();
    sinks.add("eval");              // Code injection
    sinks.add("exec");              // Code injection
    sinks.add("open");              // Path traversal
    sinks.add("os.system");         // Command injection
    sinks.add("os.popen");          // Command injection
    sinks.add("subprocess.call");   // Command injection
    sinks.add("subprocess.run");    // Command injection
    sinks.add("requests.get");      // SSRF
    sinks.add("requests.post");     // SSRF
    sinks.add("urllib.urlopen");    // SSRF
  }

  // ===========================================
  // Main Analysis Entry Point
  // ===========================================

  void analyze(ProgramNode program) {
    // Clear previous analysis
    taintedVars.clear();
    vulnerabilities.clear();

    // Analyze each statement in order
    for (ASTNode stmt : program.statements) {
      analyzeNode(stmt);
    }

    // Mark vulnerable nodes in the AST
    markVulnerableNodes(program);
  }

  // ===========================================
  // Node Analysis (Recursive)
  // ===========================================

  // Analyze any AST node
  void analyzeNode(ASTNode node) {
    if (node instanceof AssignNode) {
      analyzeAssignment((AssignNode)node);
    } else if (node instanceof ExpressionStmtNode) {
      analyzeExpressionStmt((ExpressionStmtNode)node);
    } else if (node instanceof IfNode) {
      analyzeIf((IfNode)node);
    } else if (node instanceof WhileNode) {
      analyzeWhile((WhileNode)node);
    } else if (node instanceof CallNode) {
      checkSink((CallNode)node);
    }
  }

  // Analyze assignment: x = value
  void analyzeAssignment(AssignNode node) {
    String varName = node.name;
    TaintResult result = checkTaint(node.value);

    if (result.isTainted) {
      // Variable becomes tainted
      taintedVars.put(varName, new TaintInfo(result.source, result.path));
      node.tainted = true;
      node.taintSource = result.source;
    } else {
      // Variable is clean
      taintedVars.remove(varName);
      node.tainted = false;
    }

    // Propagate taint info to the value node
    propagateTaintToNode(node.value, result);
  }

  // Analyze expression statement (e.g., function call)
  void analyzeExpressionStmt(ExpressionStmtNode node) {
    if (node.expression instanceof CallNode) {
      checkSink((CallNode)node.expression);
    }
    TaintResult result = checkTaint(node.expression);
    propagateTaintToNode(node.expression, result);
  }

  // Analyze if statement
  void analyzeIf(IfNode node) {
    // Analyze condition
    TaintResult condResult = checkTaint(node.condition);
    propagateTaintToNode(node.condition, condResult);

    // Analyze body statements
    for (ASTNode stmt : node.body) {
      analyzeNode(stmt);
    }

    // Analyze else body if present
    if (node.elseBody != null) {
      for (ASTNode stmt : node.elseBody) {
        analyzeNode(stmt);
      }
    }
  }

  // Analyze while loop
  void analyzeWhile(WhileNode node) {
    // Analyze condition
    TaintResult condResult = checkTaint(node.condition);
    propagateTaintToNode(node.condition, condResult);

    // Analyze body statements (multiple passes for loops)
    // In a real analyzer, you'd do fixpoint iteration
    for (int i = 0; i < 2; i++) {  // Simple approximation
      for (ASTNode stmt : node.body) {
        analyzeNode(stmt);
      }
    }
  }

  // ===========================================
  // Taint Checking
  // ===========================================

  // Check if an expression is tainted
  TaintResult checkTaint(ASTNode node) {
    if (node instanceof CallNode) {
      return checkCallTaint((CallNode)node);
    } else if (node instanceof IdentifierNode) {
      return checkIdentifierTaint((IdentifierNode)node);
    } else if (node instanceof BinOpNode) {
      return checkBinOpTaint((BinOpNode)node);
    } else if (node instanceof StringNode || node instanceof NumberNode || node instanceof BooleanNode) {
      // Literals are never tainted
      return new TaintResult(false, "", "");
    }
    return new TaintResult(false, "", "");
  }

  // Check taint for function calls
  TaintResult checkCallTaint(CallNode node) {
    // Check if this is a taint source
    if (sources.contains(node.func)) {
      node.tainted = true;
      node.taintSource = node.func + "()";
      return new TaintResult(true, node.func + "()", node.func + "()");
    }

    // Check if any argument is tainted (for non-source calls)
    for (ASTNode arg : node.args) {
      TaintResult argResult = checkTaint(arg);
      if (argResult.isTainted) {
        return argResult;
      }
    }

    return new TaintResult(false, "", "");
  }

  // Check taint for variable references
  TaintResult checkIdentifierTaint(IdentifierNode node) {
    if (taintedVars.containsKey(node.name)) {
      TaintInfo info = taintedVars.get(node.name);
      node.tainted = true;
      node.taintSource = info.source;
      return new TaintResult(true, info.source, info.path + " -> " + node.name);
    }
    return new TaintResult(false, "", "");
  }

  // Check taint for binary operations
  TaintResult checkBinOpTaint(BinOpNode node) {
    TaintResult leftResult = checkTaint(node.left);
    TaintResult rightResult = node.right != null ? checkTaint(node.right) : new TaintResult(false, "", "");

    // Taint propagates through concatenation and most operations
    if (leftResult.isTainted || rightResult.isTainted) {
      String source = leftResult.isTainted ? leftResult.source : rightResult.source;
      String path = leftResult.isTainted ? leftResult.path : rightResult.path;
      return new TaintResult(true, source, path + " -> " + node.op + " operation");
    }

    return new TaintResult(false, "", "");
  }

  // ===========================================
  // Sink Checking (Vulnerability Detection)
  // ===========================================

  // Check if a call is a dangerous sink with tainted data
  void checkSink(CallNode node) {
    if (!sinks.contains(node.func)) {
      return;  // Not a sink
    }

    // Check each argument for taint
    for (ASTNode arg : node.args) {
      TaintResult result = checkTaint(arg);
      if (result.isTainted) {
        // VULNERABILITY FOUND!
        node.isVulnerable = true;
        node.tainted = true;
        node.taintSource = result.source;

        String vulnType = getVulnType(node.func);
        Vulnerability vuln = new Vulnerability(
          node.line,
          vulnType,
          node.func,
          result.path + " -> " + node.func + "()",
          node
        );
        vulnerabilities.add(vuln);

        println("VULNERABILITY: " + vuln.toString());
      }
    }
  }

  // Get vulnerability type for a sink function
  String getVulnType(String func) {
    if (func.equals("eval") || func.equals("exec")) {
      return "Code Injection";
    } else if (func.equals("open")) {
      return "Path Traversal";
    } else if (func.equals("os.system") || func.equals("os.popen") ||
               func.startsWith("subprocess.")) {
      return "Command Injection";
    } else if (func.startsWith("requests.") || func.equals("urllib.urlopen")) {
      return "SSRF";
    }
    return "Unknown Vulnerability";
  }

  // ===========================================
  // Taint Propagation to AST Nodes
  // ===========================================

  // Propagate taint information to AST nodes for visualization
  void propagateTaintToNode(ASTNode node, TaintResult result) {
    if (result.isTainted) {
      node.tainted = true;
      node.taintSource = result.source;
    }

    // Recursively propagate to children
    for (ASTNode child : node.getChildren()) {
      TaintResult childResult = checkTaint(child);
      propagateTaintToNode(child, childResult);
    }
  }

  // Mark all vulnerable nodes in the entire AST
  void markVulnerableNodes(ProgramNode program) {
    markNodeRecursive(program);
  }

  void markNodeRecursive(ASTNode node) {
    // Check if this is a vulnerable sink
    if (node instanceof CallNode) {
      CallNode call = (CallNode)node;
      if (sinks.contains(call.func)) {
        for (ASTNode arg : call.args) {
          TaintResult result = checkTaint(arg);
          if (result.isTainted) {
            call.isVulnerable = true;
          }
        }
      }
    }

    // Recurse into children
    for (ASTNode child : node.getChildren()) {
      markNodeRecursive(child);
    }
  }

  // ===========================================
  // Results Access
  // ===========================================

  ArrayList<Vulnerability> getVulnerabilities() {
    return vulnerabilities;
  }

  boolean hasVulnerabilities() {
    return vulnerabilities.size() > 0;
  }

  int getVulnerabilityCount() {
    return vulnerabilities.size();
  }
}

// ===========================================
// Helper Classes
// ===========================================

// Information about a tainted variable
class TaintInfo {
  String source;  // Original taint source (e.g., "input()")
  String path;    // Path the taint took to get here

  TaintInfo(String source, String path) {
    this.source = source;
    this.path = path;
  }
}

// Result of checking if something is tainted
class TaintResult {
  boolean isTainted;
  String source;   // Original source of taint
  String path;     // How taint propagated

  TaintResult(boolean isTainted, String source, String path) {
    this.isTainted = isTainted;
    this.source = source;
    this.path = path;
  }
}
