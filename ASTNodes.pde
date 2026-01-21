// ===========================================
// AST Node Classes for Mini-Python SAST Tool
// ===========================================
// These classes represent the structure of parsed Python code
// Each node type corresponds to a Python language construct

// Base class for all AST nodes
abstract class ASTNode {
  int line;           // Source line number
  PVector pos;        // Position for visualization
  boolean tainted;    // Is this node tainted?
  boolean isVulnerable; // Does this represent a vulnerability?
  String taintSource; // Where did the taint come from?

  ASTNode(int line) {
    this.line = line;
    this.pos = new PVector(0, 0);
    this.tainted = false;
    this.isVulnerable = false;
    this.taintSource = "";
  }

  // Get display label for visualization
  abstract String getLabel();

  // Get all child nodes for tree traversal
  abstract ArrayList<ASTNode> getChildren();
}

// ===========================================
// Program Node - The root of the AST
// ===========================================
class ProgramNode extends ASTNode {
  ArrayList<ASTNode> statements;

  ProgramNode(ArrayList<ASTNode> statements) {
    super(0);
    this.statements = statements;
  }

  String getLabel() { return "Program"; }

  ArrayList<ASTNode> getChildren() {
    return statements;
  }
}

// ===========================================
// Assignment: x = value
// ===========================================
class AssignNode extends ASTNode {
  String name;      // Variable name
  ASTNode value;    // Right-hand side expression

  AssignNode(int line, String name, ASTNode value) {
    super(line);
    this.name = name;
    this.value = value;
  }

  String getLabel() {
    return name + " =";
  }

  ArrayList<ASTNode> getChildren() {
    ArrayList<ASTNode> children = new ArrayList<ASTNode>();
    children.add(value);
    return children;
  }
}

// ===========================================
// Function Call: func(arg1, arg2, ...)
// ===========================================
class CallNode extends ASTNode {
  String func;              // Function name (e.g., "input", "open", "eval")
  ArrayList<ASTNode> args;  // Arguments passed to function

  CallNode(int line, String func, ArrayList<ASTNode> args) {
    super(line);
    this.func = func;
    this.args = args;
  }

  String getLabel() {
    return func + "()";
  }

  ArrayList<ASTNode> getChildren() {
    return args;
  }

  // Check if this is a taint source (user input)
  boolean isSource() {
    return func.equals("input");
  }

  // Check if this is a security-sensitive sink
  boolean isSink() {
    return func.equals("open") ||
           func.equals("eval") ||
           func.equals("exec") ||
           func.equals("os.system") ||
           func.equals("requests.get") ||
           func.equals("requests.post");
  }

  // Get vulnerability type description
  String getVulnType() {
    if (func.equals("open")) return "Path Traversal";
    if (func.equals("eval") || func.equals("exec")) return "Code Injection";
    if (func.equals("os.system")) return "Command Injection";
    if (func.startsWith("requests.")) return "SSRF";
    return "Unknown";
  }
}

// ===========================================
// If Statement: if condition: body
// ===========================================
class IfNode extends ASTNode {
  ASTNode condition;
  ArrayList<ASTNode> body;
  ArrayList<ASTNode> elseBody;  // Optional else block

  IfNode(int line, ASTNode condition, ArrayList<ASTNode> body, ArrayList<ASTNode> elseBody) {
    super(line);
    this.condition = condition;
    this.body = body;
    this.elseBody = elseBody;
  }

  String getLabel() { return "if"; }

  ArrayList<ASTNode> getChildren() {
    ArrayList<ASTNode> children = new ArrayList<ASTNode>();
    children.add(condition);
    children.addAll(body);
    if (elseBody != null) {
      children.addAll(elseBody);
    }
    return children;
  }
}

// ===========================================
// While Loop: while condition: body
// ===========================================
class WhileNode extends ASTNode {
  ASTNode condition;
  ArrayList<ASTNode> body;

  WhileNode(int line, ASTNode condition, ArrayList<ASTNode> body) {
    super(line);
    this.condition = condition;
    this.body = body;
  }

  String getLabel() { return "while"; }

  ArrayList<ASTNode> getChildren() {
    ArrayList<ASTNode> children = new ArrayList<ASTNode>();
    children.add(condition);
    children.addAll(body);
    return children;
  }
}

// ===========================================
// Binary Operation: left op right (e.g., x + y)
// ===========================================
class BinOpNode extends ASTNode {
  String op;        // Operator: +, -, *, /, ==, !=, <, >, etc.
  ASTNode left;
  ASTNode right;

  BinOpNode(int line, String op, ASTNode left, ASTNode right) {
    super(line);
    this.op = op;
    this.left = left;
    this.right = right;
  }

  String getLabel() { return op; }

  ArrayList<ASTNode> getChildren() {
    ArrayList<ASTNode> children = new ArrayList<ASTNode>();
    children.add(left);
    children.add(right);
    return children;
  }
}

// ===========================================
// Identifier (Variable Reference): x
// ===========================================
class IdentifierNode extends ASTNode {
  String name;

  IdentifierNode(int line, String name) {
    super(line);
    this.name = name;
  }

  String getLabel() { return name; }

  ArrayList<ASTNode> getChildren() {
    return new ArrayList<ASTNode>();
  }
}

// ===========================================
// String Literal: "hello"
// ===========================================
class StringNode extends ASTNode {
  String value;

  StringNode(int line, String value) {
    super(line);
    this.value = value;
  }

  String getLabel() {
    // Truncate long strings for display
    if (value.length() > 10) {
      return "\"" + value.substring(0, 7) + "...\"";
    }
    return "\"" + value + "\"";
  }

  ArrayList<ASTNode> getChildren() {
    return new ArrayList<ASTNode>();
  }
}

// ===========================================
// Number Literal: 42, 3.14
// ===========================================
class NumberNode extends ASTNode {
  float value;

  NumberNode(int line, float value) {
    super(line);
    this.value = value;
  }

  String getLabel() {
    // Display integers without decimal point
    if (value == (int)value) {
      return String.valueOf((int)value);
    }
    return String.valueOf(value);
  }

  ArrayList<ASTNode> getChildren() {
    return new ArrayList<ASTNode>();
  }
}

// ===========================================
// Boolean Literal: True, False
// ===========================================
class BooleanNode extends ASTNode {
  boolean value;

  BooleanNode(int line, boolean value) {
    super(line);
    this.value = value;
  }

  String getLabel() {
    return value ? "True" : "False";
  }

  ArrayList<ASTNode> getChildren() {
    return new ArrayList<ASTNode>();
  }
}

// ===========================================
// Expression Statement (standalone expression)
// ===========================================
class ExpressionStmtNode extends ASTNode {
  ASTNode expression;

  ExpressionStmtNode(int line, ASTNode expression) {
    super(line);
    this.expression = expression;
  }

  String getLabel() { return "expr"; }

  ArrayList<ASTNode> getChildren() {
    ArrayList<ASTNode> children = new ArrayList<ASTNode>();
    children.add(expression);
    return children;
  }
}

// ===========================================
// Vulnerability Finding - Not an AST node,
// but represents a detected security issue
// ===========================================
class Vulnerability {
  int line;
  String type;        // e.g., "Code Injection", "SSRF"
  String message;     // Description of the vulnerability
  String sink;        // The dangerous function called
  String taintPath;   // How the taint reached the sink
  ASTNode node;       // The AST node where vuln was found

  Vulnerability(int line, String type, String sink, String taintPath, ASTNode node) {
    this.line = line;
    this.type = type;
    this.sink = sink;
    this.taintPath = taintPath;
    this.node = node;
    this.message = type + ": Tainted data flows to " + sink + "()";
  }

  String toString() {
    return "Line " + line + ": " + message + "\n  Path: " + taintPath;
  }
}
