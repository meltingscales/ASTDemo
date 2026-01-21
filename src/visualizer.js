/**
 * AST Visualizer using D3.js
 *
 * Renders the AST as an interactive tree with:
 * - Color-coded nodes based on taint status
 * - Zoom and pan support
 * - Click for node details
 * - Animated taint flow
 */

class ASTVisualizer {
  constructor(containerId) {
    this.container = document.getElementById(containerId);
    this.svg = d3.select('#ast-svg');
    this.tooltip = document.getElementById('node-tooltip');

    // Colors matching CSS variables
    this.colors = {
      safe: '#2ecc71',
      source: '#f1c40f',
      tainted: '#e67e22',
      sink: '#9b59b6',
      vulnerable: '#e74c3c',
      default: '#3498db'
    };

    // Layout settings
    this.nodeRadius = 8;
    this.nodeSpacingX = 20;
    this.nodeSpacingY = 60;

    // Store annotations
    this.annotations = new Map();

    // Setup SVG and zoom
    this.setupSVG();
  }

  /**
   * Setup SVG with zoom behavior
   */
  setupSVG() {
    const container = this.container;

    // Clear previous content
    this.svg.selectAll('*').remove();

    // Create main group for zoom/pan
    this.g = this.svg.append('g').attr('class', 'main-group');

    // Add zoom behavior
    const zoom = d3.zoom()
      .scaleExtent([0.1, 3])
      .on('zoom', (event) => {
        this.g.attr('transform', event.transform);
      });

    this.svg.call(zoom);

    // Initial centering will happen after layout
  }

  /**
   * Main render function
   */
  render(ast, annotations) {
    if (!ast) return;

    this.annotations = annotations;
    this.setupSVG();

    // Convert AST to D3 hierarchy format
    const hierarchyData = this.astToHierarchy(ast);

    // Create D3 hierarchy
    const root = d3.hierarchy(hierarchyData);

    // Create tree layout
    const treeLayout = d3.tree()
      .nodeSize([this.nodeSpacingX * 3, this.nodeSpacingY]);

    // Apply layout
    treeLayout(root);

    // Calculate bounds for centering
    let minX = Infinity, maxX = -Infinity;
    root.each(d => {
      minX = Math.min(minX, d.x);
      maxX = Math.max(maxX, d.x);
    });

    // Center the tree
    const containerRect = this.container.getBoundingClientRect();
    const offsetX = containerRect.width / 2;
    const offsetY = 50;

    // Draw links (edges)
    this.g.selectAll('.link')
      .data(root.links())
      .enter()
      .append('path')
      .attr('class', d => {
        const targetAnnotation = this.annotations.get(d.target.data.node);
        return 'link' + (targetAnnotation && targetAnnotation.tainted ? ' tainted' : '');
      })
      .attr('d', d => {
        return `M${d.source.x + offsetX},${d.source.y + offsetY}
                C${d.source.x + offsetX},${(d.source.y + d.target.y) / 2 + offsetY}
                 ${d.target.x + offsetX},${(d.source.y + d.target.y) / 2 + offsetY}
                 ${d.target.x + offsetX},${d.target.y + offsetY}`;
      });

    // Draw nodes
    const nodes = this.g.selectAll('.node')
      .data(root.descendants())
      .enter()
      .append('g')
      .attr('class', 'node')
      .attr('transform', d => `translate(${d.x + offsetX},${d.y + offsetY})`)
      .on('mouseover', (event, d) => this.showTooltip(event, d))
      .on('mouseout', () => this.hideTooltip())
      .on('click', (event, d) => this.onNodeClick(event, d));

    // Node circles
    nodes.append('circle')
      .attr('r', d => this.getNodeRadius(d))
      .attr('fill', d => this.getNodeColor(d))
      .attr('stroke', d => {
        const annotation = this.annotations.get(d.data.node);
        if (annotation && annotation.isVulnerable) {
          return this.colors.vulnerable;
        }
        return 'rgba(255,255,255,0.2)';
      })
      .attr('stroke-width', d => {
        const annotation = this.annotations.get(d.data.node);
        return annotation && annotation.isVulnerable ? 3 : 1;
      });

    // Node labels
    nodes.append('text')
      .attr('dy', d => -this.getNodeRadius(d) - 5)
      .attr('text-anchor', 'middle')
      .text(d => this.truncate(d.data.label, 15))
      .attr('fill', '#eee')
      .attr('font-size', '10px');

    // Vulnerability indicators (pulsing warning)
    nodes.filter(d => {
      const annotation = this.annotations.get(d.data.node);
      return annotation && annotation.isVulnerable;
    })
    .append('text')
    .attr('class', 'vuln-indicator')
    .attr('dy', 4)
    .attr('text-anchor', 'middle')
    .text('!')
    .attr('fill', '#fff')
    .attr('font-size', '12px')
    .attr('font-weight', 'bold');

    // Auto-fit view
    this.fitView(root, offsetX, offsetY);
  }

  /**
   * Convert Acorn AST to D3 hierarchy format
   */
  astToHierarchy(node, depth = 0) {
    if (!node || typeof node !== 'object') {
      return null;
    }

    // Create hierarchy node
    const result = {
      label: this.getNodeLabel(node),
      type: node.type,
      node: node,  // Keep reference to original AST node
      children: []
    };

    // Get child nodes based on node type
    const childKeys = this.getChildKeys(node);

    for (const key of childKeys) {
      const child = node[key];
      if (!child) continue;

      if (Array.isArray(child)) {
        for (const item of child) {
          if (item && item.type) {
            const childNode = this.astToHierarchy(item, depth + 1);
            if (childNode) {
              result.children.push(childNode);
            }
          }
        }
      } else if (child.type) {
        const childNode = this.astToHierarchy(child, depth + 1);
        if (childNode) {
          result.children.push(childNode);
        }
      }
    }

    return result;
  }

  /**
   * Get child property keys for each AST node type
   */
  getChildKeys(node) {
    const childKeyMap = {
      Program: ['body'],
      VariableDeclaration: ['declarations'],
      VariableDeclarator: ['id', 'init'],
      FunctionDeclaration: ['id', 'params', 'body'],
      FunctionExpression: ['id', 'params', 'body'],
      ArrowFunctionExpression: ['params', 'body'],
      BlockStatement: ['body'],
      ExpressionStatement: ['expression'],
      CallExpression: ['callee', 'arguments'],
      MemberExpression: ['object', 'property'],
      AssignmentExpression: ['left', 'right'],
      BinaryExpression: ['left', 'right'],
      UnaryExpression: ['argument'],
      IfStatement: ['test', 'consequent', 'alternate'],
      WhileStatement: ['test', 'body'],
      ForStatement: ['init', 'test', 'update', 'body'],
      ForInStatement: ['left', 'right', 'body'],
      ForOfStatement: ['left', 'right', 'body'],
      ReturnStatement: ['argument'],
      ObjectExpression: ['properties'],
      Property: ['key', 'value'],
      ArrayExpression: ['elements'],
      TemplateLiteral: ['expressions'],
      ConditionalExpression: ['test', 'consequent', 'alternate'],
      LogicalExpression: ['left', 'right'],
      NewExpression: ['callee', 'arguments'],
      ThrowStatement: ['argument'],
      TryStatement: ['block', 'handler', 'finalizer'],
      CatchClause: ['param', 'body'],
    };

    return childKeyMap[node.type] || [];
  }

  /**
   * Get display label for AST node
   */
  getNodeLabel(node) {
    switch (node.type) {
      case 'Program':
        return 'Program';
      case 'VariableDeclaration':
        return node.kind; // 'const', 'let', 'var'
      case 'VariableDeclarator':
        return node.id ? node.id.name : 'var';
      case 'Identifier':
        return node.name;
      case 'Literal':
        if (typeof node.value === 'string') {
          return `"${this.truncate(node.value, 10)}"`;
        }
        return String(node.value);
      case 'CallExpression':
        return this.getCallLabel(node);
      case 'MemberExpression':
        return this.getMemberLabel(node);
      case 'BinaryExpression':
      case 'LogicalExpression':
        return node.operator;
      case 'AssignmentExpression':
        return '=';
      case 'FunctionDeclaration':
      case 'FunctionExpression':
        return node.id ? `fn ${node.id.name}` : 'fn';
      case 'ArrowFunctionExpression':
        return '=>';
      case 'IfStatement':
        return 'if';
      case 'WhileStatement':
        return 'while';
      case 'ForStatement':
        return 'for';
      case 'ReturnStatement':
        return 'return';
      case 'BlockStatement':
        return '{ }';
      case 'ExpressionStatement':
        return 'expr';
      case 'ObjectExpression':
        return '{ }';
      case 'ArrayExpression':
        return '[ ]';
      case 'TemplateLiteral':
        return '`...`';
      default:
        return node.type;
    }
  }

  /**
   * Get label for CallExpression
   */
  getCallLabel(node) {
    if (node.callee.type === 'Identifier') {
      return node.callee.name + '()';
    } else if (node.callee.type === 'MemberExpression') {
      const prop = node.callee.property;
      return (prop.name || prop.value) + '()';
    }
    return 'call()';
  }

  /**
   * Get label for MemberExpression
   */
  getMemberLabel(node) {
    const prop = node.property;
    const propName = prop.name || prop.value;
    if (node.object.type === 'Identifier') {
      return node.object.name + '.' + propName;
    }
    return '.' + propName;
  }

  /**
   * Get node color based on taint status
   */
  getNodeColor(d) {
    const annotation = this.annotations.get(d.data.node);

    if (!annotation) return this.colors.default;

    if (annotation.isVulnerable) return this.colors.vulnerable;
    if (annotation.isSink) return this.colors.sink;
    if (annotation.isSource) return this.colors.source;
    if (annotation.tainted) return this.colors.tainted;

    return this.colors.safe;
  }

  /**
   * Get node radius based on importance
   */
  getNodeRadius(d) {
    const annotation = this.annotations.get(d.data.node);

    if (annotation && annotation.isVulnerable) return 12;
    if (annotation && (annotation.isSource || annotation.isSink)) return 10;
    if (d.data.type === 'Program') return 14;

    return this.nodeRadius;
  }

  /**
   * Show tooltip on hover
   */
  showTooltip(event, d) {
    const annotation = this.annotations.get(d.data.node) || {};
    const node = d.data.node;

    let header = `<strong>${d.data.type}</strong>`;
    let body = `<div>Label: ${d.data.label}</div>`;

    if (node.loc) {
      body += `<div>Line: ${node.loc.start.line}</div>`;
    }

    if (annotation.isSource) {
      body += `<div class="taint-info">Taint Source</div>`;
    }

    if (annotation.isSink) {
      body += `<div class="taint-info">Security Sink</div>`;
    }

    if (annotation.tainted && annotation.taintSource) {
      body += `<div class="taint-info">Tainted from: ${annotation.taintSource}</div>`;
    }

    if (annotation.isVulnerable) {
      body += `<div class="vuln-info">VULNERABLE!</div>`;
    }

    this.tooltip.querySelector('.tooltip-header').innerHTML = header;
    this.tooltip.querySelector('.tooltip-body').innerHTML = body;

    this.tooltip.style.left = (event.pageX + 15) + 'px';
    this.tooltip.style.top = (event.pageY + 15) + 'px';
    this.tooltip.classList.remove('hidden');
  }

  /**
   * Hide tooltip
   */
  hideTooltip() {
    this.tooltip.classList.add('hidden');
  }

  /**
   * Handle node click
   */
  onNodeClick(event, d) {
    console.log('Node clicked:', d.data);
    console.log('AST Node:', d.data.node);
    console.log('Annotation:', this.annotations.get(d.data.node));
  }

  /**
   * Fit view to show entire tree
   */
  fitView(root, offsetX, offsetY) {
    const containerRect = this.container.getBoundingClientRect();

    // Calculate bounds
    let minX = Infinity, maxX = -Infinity;
    let minY = Infinity, maxY = -Infinity;

    root.each(d => {
      minX = Math.min(minX, d.x + offsetX - 50);
      maxX = Math.max(maxX, d.x + offsetX + 50);
      minY = Math.min(minY, d.y + offsetY - 50);
      maxY = Math.max(maxY, d.y + offsetY + 50);
    });

    const width = maxX - minX;
    const height = maxY - minY;

    const scale = Math.min(
      containerRect.width / width,
      containerRect.height / height,
      1.5  // Max scale
    ) * 0.9;  // 90% to add margin

    const translateX = (containerRect.width - width * scale) / 2 - minX * scale;
    const translateY = 20;

    this.svg.call(
      d3.zoom().transform,
      d3.zoomIdentity.translate(translateX, translateY).scale(scale)
    );
  }

  /**
   * Truncate long strings
   */
  truncate(str, maxLen) {
    if (!str) return '';
    if (str.length <= maxLen) return str;
    return str.substring(0, maxLen - 2) + '..';
  }
}
