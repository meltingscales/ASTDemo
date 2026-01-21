// ===========================================
// Mini-Python SAST Visualizer
// ===========================================
// A beginner-friendly SAST tool that demonstrates:
// - Lexical analysis (tokenizing)
// - Parsing (building an AST)
// - Taint analysis (tracking dangerous data)
// - Visualization (seeing the security analysis)
//
// Press 'L' to load a Python file
// Press 'R' to reload current file
// Press 'A' to animate taint flow
// Press '1', '2', '3' for example files
// Use mouse to pan, click nodes for details

// ===========================================
// Global State
// ===========================================

// Core components
Lexer lexer;
Parser parser;
TaintAnalyzer analyzer;
Visualizer visualizer;

// Current analysis
ProgramNode ast;
ArrayList<Vulnerability> vulnerabilities;
String currentSource = "";
String currentFile = "none";

// UI state
boolean showHelp = true;
float lastMouseX, lastMouseY;
boolean dragging = false;

// ===========================================
// Setup
// ===========================================

void setup() {
  size(1200, 800);
  smooth();

  // Initialize components
  analyzer = new TaintAnalyzer();
  visualizer = new Visualizer();

  // Load default example
  loadExample("vulnerable");
}

// ===========================================
// Main Draw Loop
// ===========================================

void draw() {
  // Background
  background(visualizer.COLOR_BACKGROUND);

  // Update animation
  visualizer.updateAnimation();

  // Draw the AST
  if (ast != null) {
    visualizer.draw(ast, vulnerabilities);
  }

  // Draw help overlay
  if (showHelp) {
    drawHelp();
  }

  // Update hover state
  if (ast != null) {
    visualizer.checkHover(ast, mouseX, mouseY);
  }
}

// ===========================================
// Help Overlay
// ===========================================

void drawHelp() {
  float x = 10;
  float y = 50;

  fill(visualizer.COLOR_BACKGROUND, 220);
  noStroke();
  rect(x, y, 220, 180, 5);

  fill(visualizer.COLOR_TEXT);
  textAlign(LEFT, TOP);
  textSize(14);
  text("Keyboard Controls:", x + 10, y + 10);

  textSize(11);
  fill(visualizer.COLOR_TEXT, 200);
  text("1 - Load safe.py", x + 15, y + 35);
  text("2 - Load vulnerable.py", x + 15, y + 52);
  text("3 - Load complex.py", x + 15, y + 69);
  text("L - Load custom file", x + 15, y + 86);
  text("R - Reload current file", x + 15, y + 103);
  text("A - Animate taint flow", x + 15, y + 120);
  text("H - Toggle this help", x + 15, y + 137);
  text("Drag - Pan view", x + 15, y + 154);

  // Current file indicator
  fill(visualizer.COLOR_TEXT, 150);
  textSize(10);
  text("Current: " + currentFile, x + 10, y + 175);
}

// ===========================================
// File Loading
// ===========================================

// Load an example file
void loadExample(String name) {
  String path = sketchPath("examples/" + name + ".py");
  loadFile(path);
}

// Load a Python file and analyze it
void loadFile(String path) {
  println("Loading: " + path);

  // Read file
  String[] lines = loadStrings(path);
  if (lines == null) {
    println("Error: Could not load file: " + path);
    loadDefaultExample();
    return;
  }

  // Join lines
  String source = join(lines, "\n");
  currentSource = source;
  currentFile = path.substring(path.lastIndexOf('/') + 1);

  analyzeSource(source);
}

// Analyze source code
void analyzeSource(String source) {
  println("\n=== Analyzing Source ===");
  println(source);
  println("========================\n");

  // Lexical analysis
  println("Step 1: Tokenizing...");
  lexer = new Lexer(source);
  ArrayList<Token> tokens = lexer.tokenize();

  println("Tokens:");
  for (Token t : tokens) {
    println("  " + t);
  }
  println("");

  // Parsing
  println("Step 2: Parsing...");
  parser = new Parser(tokens);
  ast = parser.parseProgram();
  println("AST built with " + countNodes(ast) + " nodes\n");

  // Taint analysis
  println("Step 3: Taint Analysis...");
  analyzer.analyze(ast);
  vulnerabilities = analyzer.getVulnerabilities();
  println("Found " + vulnerabilities.size() + " vulnerabilities\n");

  // Layout for visualization
  println("Step 4: Laying out tree...");
  visualizer.layoutTree(ast);
  visualizer.targetScrollX = 0;
  visualizer.targetScrollY = 0;

  println("Analysis complete!\n");
}

// Count nodes in AST
int countNodes(ASTNode node) {
  if (node == null) return 0;
  int count = 1;
  for (ASTNode child : node.getChildren()) {
    count += countNodes(child);
  }
  return count;
}

// Load a default example if file loading fails
void loadDefaultExample() {
  currentFile = "default (embedded)";
  String source =
    "# Example: Tainted data flowing to eval\n" +
    "user_input = input(\"Enter code: \")\n" +
    "result = eval(user_input)\n" +
    "print(result)\n";

  currentSource = source;
  analyzeSource(source);
}

// ===========================================
// Input Handling
// ===========================================

void keyPressed() {
  // Load examples
  if (key == '1') {
    loadExample("safe");
  } else if (key == '2') {
    loadExample("vulnerable");
  } else if (key == '3') {
    loadExample("complex");
  }

  // Reload
  else if (key == 'r' || key == 'R') {
    if (currentSource.length() > 0) {
      analyzeSource(currentSource);
    }
  }

  // Animate
  else if (key == 'a' || key == 'A') {
    visualizer.startAnimation();
  }

  // Toggle help
  else if (key == 'h' || key == 'H') {
    showHelp = !showHelp;
  }

  // Load file dialog
  else if (key == 'l' || key == 'L') {
    selectInput("Select a Python file:", "fileSelected");
  }
}

// Callback for file selection
void fileSelected(File selection) {
  if (selection != null) {
    loadFile(selection.getAbsolutePath());
  }
}

void mousePressed() {
  lastMouseX = mouseX;
  lastMouseY = mouseY;
  dragging = true;

  // Check for node click
  if (ast != null) {
    visualizer.handleClick(ast, mouseX, mouseY);
  }
}

void mouseReleased() {
  dragging = false;
}

void mouseDragged() {
  if (dragging) {
    float dx = mouseX - lastMouseX;
    float dy = mouseY - lastMouseY;
    visualizer.scroll(dx, dy);
    lastMouseX = mouseX;
    lastMouseY = mouseY;
  }
}

void mouseWheel(MouseEvent event) {
  float scroll = event.getCount() * -20;
  visualizer.scroll(0, scroll);
}
