// ===========================================
// AST Visualizer for Mini-Python SAST
// ===========================================
// Renders the AST as a beautiful tree with color-coded
// nodes showing taint flow and vulnerabilities

class Visualizer {
  // Colors for different node states
  color COLOR_SAFE;         // Green - clean data
  color COLOR_SOURCE;       // Yellow - taint source
  color COLOR_TAINTED;      // Orange - tainted data
  color COLOR_VULNERABLE;   // Red - vulnerability!
  color COLOR_CONTROL;      // Blue - control flow (if/while)
  color COLOR_LITERAL;      // Gray - literals
  color COLOR_BACKGROUND;   // Dark background
  color COLOR_LINE;         // Connection lines
  color COLOR_TEXT;         // Text color

  // Layout settings
  int nodeWidth = 100;
  int nodeHeight = 40;
  int levelHeight = 80;
  int horizontalGap = 20;

  // Animation
  float animationProgress = 0;
  boolean animating = false;
  ArrayList<ASTNode> animationOrder;
  int currentAnimNode = 0;

  // Interaction
  ASTNode hoveredNode = null;
  ASTNode selectedNode = null;

  // Scrolling
  float scrollX = 0;
  float scrollY = 0;
  float targetScrollX = 0;
  float targetScrollY = 0;

  Visualizer() {
    // Beautiful color palette
    COLOR_SAFE = color(46, 204, 113);        // Emerald green
    COLOR_SOURCE = color(241, 196, 15);      // Sunflower yellow
    COLOR_TAINTED = color(230, 126, 34);     // Carrot orange
    COLOR_VULNERABLE = color(231, 76, 60);   // Alizarin red
    COLOR_CONTROL = color(52, 152, 219);     // Peter river blue
    COLOR_LITERAL = color(149, 165, 166);    // Concrete gray
    COLOR_BACKGROUND = color(44, 62, 80);    // Wet asphalt
    COLOR_LINE = color(127, 140, 141);       // Asbestos
    COLOR_TEXT = color(236, 240, 241);       // Clouds white
  }

  // ===========================================
  // Layout Calculation
  // ===========================================

  // Calculate positions for all nodes in the tree
  void layoutTree(ASTNode root) {
    if (root == null) return;

    // First pass: calculate subtree widths
    calculateWidths(root);

    // Second pass: assign positions
    float startX = width / 2;
    float startY = 60;
    assignPositions(root, startX, startY);

    // Build animation order (breadth-first)
    animationOrder = new ArrayList<ASTNode>();
    buildAnimationOrder(root);
  }

  // Calculate width needed for each subtree
  float calculateWidths(ASTNode node) {
    ArrayList<ASTNode> children = node.getChildren();

    if (children.size() == 0) {
      return nodeWidth;
    }

    float totalWidth = 0;
    for (ASTNode child : children) {
      totalWidth += calculateWidths(child) + horizontalGap;
    }
    totalWidth -= horizontalGap;  // Remove last gap

    return max(totalWidth, nodeWidth);
  }

  // Assign x,y positions to nodes
  void assignPositions(ASTNode node, float x, float y) {
    node.pos = new PVector(x, y);

    ArrayList<ASTNode> children = node.getChildren();
    if (children.size() == 0) return;

    // Calculate total width of children
    float totalWidth = 0;
    float[] childWidths = new float[children.size()];
    for (int i = 0; i < children.size(); i++) {
      childWidths[i] = calculateWidths(children.get(i));
      totalWidth += childWidths[i] + horizontalGap;
    }
    totalWidth -= horizontalGap;

    // Position children centered under parent
    float childX = x - totalWidth / 2;
    float childY = y + levelHeight;

    for (int i = 0; i < children.size(); i++) {
      ASTNode child = children.get(i);
      float childCenterX = childX + childWidths[i] / 2;
      assignPositions(child, childCenterX, childY);
      childX += childWidths[i] + horizontalGap;
    }
  }

  // Build breadth-first order for animation
  void buildAnimationOrder(ASTNode root) {
    ArrayList<ASTNode> queue = new ArrayList<ASTNode>();
    queue.add(root);

    while (queue.size() > 0) {
      ASTNode node = queue.remove(0);
      animationOrder.add(node);
      for (ASTNode child : node.getChildren()) {
        queue.add(child);
      }
    }
  }

  // ===========================================
  // Drawing
  // ===========================================

  // Main draw function
  void draw(ASTNode root, ArrayList<Vulnerability> vulns) {
    if (root == null) return;

    // Smooth scrolling
    scrollX = lerp(scrollX, targetScrollX, 0.1);
    scrollY = lerp(scrollY, targetScrollY, 0.1);

    pushMatrix();
    translate(scrollX, scrollY);

    // Draw connections first (behind nodes)
    drawConnections(root);

    // Draw nodes
    drawNodes(root);

    popMatrix();

    // Draw UI overlay (not affected by scroll)
    drawUI(vulns);
  }

  // Draw connection lines between nodes
  void drawConnections(ASTNode node) {
    ArrayList<ASTNode> children = node.getChildren();

    for (ASTNode child : children) {
      // Determine line color based on taint
      color lineColor = COLOR_LINE;
      if (child.tainted) {
        lineColor = lerpColor(COLOR_TAINTED, COLOR_VULNERABLE, 0.5);
      }

      stroke(lineColor);
      strokeWeight(2);

      // Draw curved bezier line
      float startX = node.pos.x;
      float startY = node.pos.y + nodeHeight / 2;
      float endX = child.pos.x;
      float endY = child.pos.y - nodeHeight / 2;
      float midY = (startY + endY) / 2;

      noFill();
      bezier(startX, startY, startX, midY, endX, midY, endX, endY);

      // Draw arrow head
      drawArrow(endX, endY - 5, lineColor);

      // Recurse
      drawConnections(child);
    }
  }

  // Draw arrow head
  void drawArrow(float x, float y, color c) {
    fill(c);
    noStroke();
    triangle(x - 5, y - 8, x + 5, y - 8, x, y);
  }

  // Draw all nodes recursively
  void drawNodes(ASTNode node) {
    // Check animation visibility
    if (animating) {
      int idx = animationOrder.indexOf(node);
      if (idx > currentAnimNode) return;  // Don't draw yet
    }

    drawNode(node);

    for (ASTNode child : node.getChildren()) {
      drawNodes(child);
    }
  }

  // Draw a single node
  void drawNode(ASTNode node) {
    float x = node.pos.x;
    float y = node.pos.y;

    // Determine node color
    color nodeColor = getNodeColor(node);

    // Check if hovered
    boolean isHovered = (node == hoveredNode);
    boolean isSelected = (node == selectedNode);

    // Draw shadow
    noStroke();
    fill(0, 50);
    rect(x - nodeWidth/2 + 3, y - nodeHeight/2 + 3, nodeWidth, nodeHeight, 8);

    // Draw node rectangle
    if (isSelected) {
      stroke(255);
      strokeWeight(3);
    } else if (isHovered) {
      stroke(255, 200);
      strokeWeight(2);
    } else {
      noStroke();
    }

    fill(nodeColor);
    rect(x - nodeWidth/2, y - nodeHeight/2, nodeWidth, nodeHeight, 8);

    // Draw vulnerability indicator
    if (node.isVulnerable) {
      drawVulnerabilityBadge(x, y);
    }

    // Draw taint indicator
    if (node.tainted && !node.isVulnerable) {
      drawTaintIndicator(x, y);
    }

    // Draw label
    fill(COLOR_TEXT);
    textAlign(CENTER, CENTER);
    textSize(12);
    String label = node.getLabel();
    if (label.length() > 12) {
      label = label.substring(0, 10) + "..";
    }
    text(label, x, y);

    // Draw line number
    fill(COLOR_TEXT, 150);
    textSize(9);
    textAlign(LEFT, TOP);
    text("L" + node.line, x - nodeWidth/2 + 4, y - nodeHeight/2 + 2);
  }

  // Get appropriate color for a node
  color getNodeColor(ASTNode node) {
    if (node.isVulnerable) {
      return COLOR_VULNERABLE;
    }

    if (node instanceof CallNode) {
      CallNode call = (CallNode)node;
      if (call.isSource()) {
        return COLOR_SOURCE;
      }
    }

    if (node.tainted) {
      return COLOR_TAINTED;
    }

    if (node instanceof IfNode || node instanceof WhileNode) {
      return COLOR_CONTROL;
    }

    if (node instanceof StringNode || node instanceof NumberNode || node instanceof BooleanNode) {
      return COLOR_LITERAL;
    }

    return COLOR_SAFE;
  }

  // Draw vulnerability warning badge
  void drawVulnerabilityBadge(float x, float y) {
    // Pulsing animation
    float pulse = sin(frameCount * 0.1) * 0.3 + 0.7;

    // Warning circle
    fill(COLOR_VULNERABLE, 255 * pulse);
    noStroke();
    ellipse(x + nodeWidth/2 - 5, y - nodeHeight/2 + 5, 20, 20);

    // Exclamation mark
    fill(255);
    textAlign(CENTER, CENTER);
    textSize(14);
    text("!", x + nodeWidth/2 - 5, y - nodeHeight/2 + 4);
  }

  // Draw taint flow indicator
  void drawTaintIndicator(float x, float y) {
    fill(COLOR_TAINTED, 200);
    noStroke();
    ellipse(x + nodeWidth/2 - 5, y - nodeHeight/2 + 5, 12, 12);
  }

  // ===========================================
  // UI Overlay
  // ===========================================

  void drawUI(ArrayList<Vulnerability> vulns) {
    // Title bar
    fill(COLOR_BACKGROUND, 230);
    noStroke();
    rect(0, 0, width, 40);

    fill(COLOR_TEXT);
    textAlign(LEFT, CENTER);
    textSize(16);
    text("Mini-Python SAST Visualizer", 20, 20);

    // Legend
    drawLegend();

    // Vulnerability panel
    if (vulns.size() > 0) {
      drawVulnerabilityPanel(vulns);
    }

    // Selected node info
    if (selectedNode != null) {
      drawNodeInfo(selectedNode);
    }
  }

  // Draw color legend
  void drawLegend() {
    float x = width - 180;
    float y = 50;
    float size = 15;
    float gap = 22;

    fill(COLOR_BACKGROUND, 200);
    noStroke();
    rect(x - 10, y - 10, 175, 140, 5);

    textAlign(LEFT, CENTER);
    textSize(11);

    // Legend items
    fill(COLOR_SAFE);
    rect(x, y, size, size, 3);
    fill(COLOR_TEXT);
    text("Safe", x + 25, y + size/2);
    y += gap;

    fill(COLOR_SOURCE);
    rect(x, y, size, size, 3);
    fill(COLOR_TEXT);
    text("Taint Source", x + 25, y + size/2);
    y += gap;

    fill(COLOR_TAINTED);
    rect(x, y, size, size, 3);
    fill(COLOR_TEXT);
    text("Tainted Data", x + 25, y + size/2);
    y += gap;

    fill(COLOR_VULNERABLE);
    rect(x, y, size, size, 3);
    fill(COLOR_TEXT);
    text("Vulnerability!", x + 25, y + size/2);
    y += gap;

    fill(COLOR_CONTROL);
    rect(x, y, size, size, 3);
    fill(COLOR_TEXT);
    text("Control Flow", x + 25, y + size/2);
  }

  // Draw vulnerability findings panel
  void drawVulnerabilityPanel(ArrayList<Vulnerability> vulns) {
    float panelHeight = min(vulns.size() * 50 + 30, 200);
    float y = height - panelHeight;

    // Panel background
    fill(COLOR_VULNERABLE, 40);
    noStroke();
    rect(0, y, width, panelHeight);

    fill(COLOR_BACKGROUND, 220);
    rect(10, y + 5, width - 20, panelHeight - 10, 5);

    // Title
    fill(COLOR_VULNERABLE);
    textAlign(LEFT, TOP);
    textSize(14);
    text("Vulnerabilities Found: " + vulns.size(), 20, y + 12);

    // List vulnerabilities
    textSize(11);
    float itemY = y + 35;
    for (int i = 0; i < min(vulns.size(), 3); i++) {
      Vulnerability v = vulns.get(i);
      fill(COLOR_TEXT);
      text("Line " + v.line + ": " + v.type + " - " + v.sink + "()", 25, itemY);
      fill(COLOR_TEXT, 150);
      textSize(10);
      text("Path: " + truncate(v.taintPath, 60), 25, itemY + 14);
      textSize(11);
      itemY += 45;
    }

    if (vulns.size() > 3) {
      fill(COLOR_TEXT, 150);
      text("... and " + (vulns.size() - 3) + " more", 25, itemY);
    }
  }

  // Draw selected node info
  void drawNodeInfo(ASTNode node) {
    float panelWidth = 250;
    float panelHeight = 100;
    float x = 10;
    float y = height - panelHeight - 10;

    // If vulnerability panel is showing, move up
    if (selectedNode.isVulnerable || selectedNode.tainted) {
      y -= 150;
    }

    fill(COLOR_BACKGROUND, 230);
    stroke(COLOR_LINE);
    strokeWeight(1);
    rect(x, y, panelWidth, panelHeight, 5);

    fill(COLOR_TEXT);
    textAlign(LEFT, TOP);
    textSize(12);
    text("Node: " + node.getLabel(), x + 10, y + 10);
    text("Line: " + node.line, x + 10, y + 28);
    text("Type: " + node.getClass().getSimpleName(), x + 10, y + 46);

    if (node.tainted) {
      fill(COLOR_TAINTED);
      text("Taint: " + truncate(node.taintSource, 25), x + 10, y + 64);
    }

    if (node.isVulnerable) {
      fill(COLOR_VULNERABLE);
      text("VULNERABLE!", x + 10, y + 82);
    }
  }

  // ===========================================
  // Interaction
  // ===========================================

  // Check if mouse is over a node
  void checkHover(ASTNode root, float mx, float my) {
    mx -= scrollX;
    my -= scrollY;
    hoveredNode = findNodeAt(root, mx, my);
  }

  // Find node at position
  ASTNode findNodeAt(ASTNode node, float mx, float my) {
    if (node == null) return null;

    float x = node.pos.x;
    float y = node.pos.y;

    if (mx >= x - nodeWidth/2 && mx <= x + nodeWidth/2 &&
        my >= y - nodeHeight/2 && my <= y + nodeHeight/2) {
      return node;
    }

    for (ASTNode child : node.getChildren()) {
      ASTNode found = findNodeAt(child, mx, my);
      if (found != null) return found;
    }

    return null;
  }

  // Handle mouse click
  void handleClick(ASTNode root, float mx, float my) {
    mx -= scrollX;
    my -= scrollY;
    selectedNode = findNodeAt(root, mx, my);
  }

  // Handle scrolling/panning
  void scroll(float dx, float dy) {
    targetScrollX += dx;
    targetScrollY += dy;
  }

  // ===========================================
  // Animation
  // ===========================================

  void startAnimation() {
    animating = true;
    currentAnimNode = 0;
    animationProgress = 0;
  }

  void updateAnimation() {
    if (!animating) return;

    animationProgress += 0.05;
    if (animationProgress >= 1) {
      animationProgress = 0;
      currentAnimNode++;
      if (currentAnimNode >= animationOrder.size()) {
        animating = false;
      }
    }
  }

  // ===========================================
  // Utilities
  // ===========================================

  String truncate(String s, int maxLen) {
    if (s.length() <= maxLen) return s;
    return s.substring(0, maxLen - 2) + "..";
  }
}
