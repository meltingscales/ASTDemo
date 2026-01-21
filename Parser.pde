// ===========================================
// Recursive Descent Parser for Mini-Python
// ===========================================
// Converts a stream of tokens into an Abstract Syntax Tree (AST)
// Uses recursive descent parsing - each grammar rule is a function

class Parser {
  ArrayList<Token> tokens;
  int pos;

  Parser(ArrayList<Token> tokens) {
    this.tokens = tokens;
    this.pos = 0;
  }

  // ===========================================
  // Main Entry Point
  // ===========================================

  // Parse the entire program
  ProgramNode parseProgram() {
    ArrayList<ASTNode> statements = new ArrayList<ASTNode>();

    // Skip leading newlines
    skipNewlines();

    while (!isAtEnd() && !check(TokenType.EOF)) {
      ASTNode stmt = parseStatement();
      if (stmt != null) {
        statements.add(stmt);
      }
      skipNewlines();
    }

    return new ProgramNode(statements);
  }

  // ===========================================
  // Statement Parsing
  // ===========================================

  // Parse a single statement
  ASTNode parseStatement() {
    // Skip empty lines
    if (check(TokenType.NEWLINE)) {
      advance();
      return null;
    }

    // If statement
    if (check(TokenType.IF)) {
      return parseIfStatement();
    }

    // While statement
    if (check(TokenType.WHILE)) {
      return parseWhileStatement();
    }

    // Assignment or expression statement
    return parseAssignmentOrExpression();
  }

  // Parse: if condition: body
  IfNode parseIfStatement() {
    int line = current().line;
    expect(TokenType.IF, "Expected 'if'");

    ASTNode condition = parseExpression();
    expect(TokenType.COLON, "Expected ':' after if condition");
    expect(TokenType.NEWLINE, "Expected newline after ':'");

    ArrayList<ASTNode> body = parseBlock();

    // Check for else clause
    ArrayList<ASTNode> elseBody = null;
    skipNewlines();
    if (check(TokenType.ELSE)) {
      advance();
      expect(TokenType.COLON, "Expected ':' after else");
      expect(TokenType.NEWLINE, "Expected newline after ':'");
      elseBody = parseBlock();
    }

    return new IfNode(line, condition, body, elseBody);
  }

  // Parse: while condition: body
  WhileNode parseWhileStatement() {
    int line = current().line;
    expect(TokenType.WHILE, "Expected 'while'");

    ASTNode condition = parseExpression();
    expect(TokenType.COLON, "Expected ':' after while condition");
    expect(TokenType.NEWLINE, "Expected newline after ':'");

    ArrayList<ASTNode> body = parseBlock();

    return new WhileNode(line, condition, body);
  }

  // Parse an indented block of statements
  ArrayList<ASTNode> parseBlock() {
    ArrayList<ASTNode> statements = new ArrayList<ASTNode>();

    if (!check(TokenType.INDENT)) {
      // Empty block or single-line - try to parse one statement
      return statements;
    }

    expect(TokenType.INDENT, "Expected indented block");

    while (!check(TokenType.DEDENT) && !check(TokenType.EOF)) {
      skipNewlines();
      if (check(TokenType.DEDENT) || check(TokenType.EOF)) break;

      ASTNode stmt = parseStatement();
      if (stmt != null) {
        statements.add(stmt);
      }
    }

    if (check(TokenType.DEDENT)) {
      advance();
    }

    return statements;
  }

  // Parse assignment (x = expr) or expression statement
  ASTNode parseAssignmentOrExpression() {
    int line = current().line;

    // Check for assignment: identifier = expression
    if (check(TokenType.IDENTIFIER) && checkNext(TokenType.EQUALS)) {
      String name = advance().value;
      advance();  // Skip '='
      ASTNode value = parseExpression();
      skipOptionalNewline();
      return new AssignNode(line, name, value);
    }

    // Otherwise it's an expression statement
    ASTNode expr = parseExpression();
    skipOptionalNewline();
    return new ExpressionStmtNode(line, expr);
  }

  // ===========================================
  // Expression Parsing (Precedence Climbing)
  // ===========================================

  // Parse any expression
  ASTNode parseExpression() {
    return parseOr();
  }

  // Parse: expr or expr
  ASTNode parseOr() {
    ASTNode left = parseAnd();

    while (check(TokenType.OR)) {
      String op = advance().value;
      ASTNode right = parseAnd();
      left = new BinOpNode(left.line, op, left, right);
    }

    return left;
  }

  // Parse: expr and expr
  ASTNode parseAnd() {
    ASTNode left = parseNot();

    while (check(TokenType.AND)) {
      String op = advance().value;
      ASTNode right = parseNot();
      left = new BinOpNode(left.line, op, left, right);
    }

    return left;
  }

  // Parse: not expr
  ASTNode parseNot() {
    if (check(TokenType.NOT)) {
      int line = current().line;
      advance();
      ASTNode operand = parseNot();
      return new BinOpNode(line, "not", operand, null);
    }
    return parseComparison();
  }

  // Parse: expr == expr, expr != expr, etc.
  ASTNode parseComparison() {
    ASTNode left = parseAddSub();

    while (check(TokenType.EQ) || check(TokenType.NE) ||
           check(TokenType.LT) || check(TokenType.GT) ||
           check(TokenType.LE) || check(TokenType.GE)) {
      String op = advance().value;
      ASTNode right = parseAddSub();
      left = new BinOpNode(left.line, op, left, right);
    }

    return left;
  }

  // Parse: expr + expr, expr - expr
  ASTNode parseAddSub() {
    ASTNode left = parseMulDiv();

    while (check(TokenType.PLUS) || check(TokenType.MINUS)) {
      String op = advance().value;
      ASTNode right = parseMulDiv();
      left = new BinOpNode(left.line, op, left, right);
    }

    return left;
  }

  // Parse: expr * expr, expr / expr
  ASTNode parseMulDiv() {
    ASTNode left = parseUnary();

    while (check(TokenType.STAR) || check(TokenType.SLASH)) {
      String op = advance().value;
      ASTNode right = parseUnary();
      left = new BinOpNode(left.line, op, left, right);
    }

    return left;
  }

  // Parse: -expr
  ASTNode parseUnary() {
    if (check(TokenType.MINUS)) {
      int line = current().line;
      advance();
      ASTNode operand = parseUnary();
      return new BinOpNode(line, "-", new NumberNode(line, 0), operand);
    }
    return parseCall();
  }

  // Parse function calls and member access
  ASTNode parseCall() {
    ASTNode expr = parsePrimary();

    while (true) {
      if (check(TokenType.LPAREN)) {
        // Function call
        expr = finishCall(expr);
      } else if (check(TokenType.DOT)) {
        // Member access: obj.method
        advance();
        String name = expect(TokenType.IDENTIFIER, "Expected method name after '.'").value;

        // Check if it's a method call
        if (check(TokenType.LPAREN)) {
          // Build the full method name (e.g., "requests.get")
          String fullName;
          if (expr instanceof IdentifierNode) {
            fullName = ((IdentifierNode)expr).name + "." + name;
          } else {
            fullName = name;
          }
          advance();  // Skip '('
          ArrayList<ASTNode> args = parseArguments();
          expect(TokenType.RPAREN, "Expected ')' after arguments");
          expr = new CallNode(expr.line, fullName, args);
        } else {
          // Just member access (we'll treat it as a call with no args for simplicity)
          expr = new CallNode(expr.line, name, new ArrayList<ASTNode>());
        }
      } else {
        break;
      }
    }

    return expr;
  }

  // Finish parsing a function call
  CallNode finishCall(ASTNode callee) {
    int line = current().line;
    advance();  // Skip '('

    String funcName;
    if (callee instanceof IdentifierNode) {
      funcName = ((IdentifierNode)callee).name;
    } else {
      funcName = "anonymous";
    }

    ArrayList<ASTNode> args = parseArguments();
    expect(TokenType.RPAREN, "Expected ')' after arguments");

    return new CallNode(line, funcName, args);
  }

  // Parse function arguments
  ArrayList<ASTNode> parseArguments() {
    ArrayList<ASTNode> args = new ArrayList<ASTNode>();

    if (!check(TokenType.RPAREN)) {
      do {
        args.add(parseExpression());
      } while (match(TokenType.COMMA));
    }

    return args;
  }

  // Parse primary expressions (literals, identifiers, parentheses)
  ASTNode parsePrimary() {
    int line = current().line;

    // Boolean literals
    if (check(TokenType.TRUE)) {
      advance();
      return new BooleanNode(line, true);
    }
    if (check(TokenType.FALSE)) {
      advance();
      return new BooleanNode(line, false);
    }

    // Number literal
    if (check(TokenType.NUMBER)) {
      String value = advance().value;
      return new NumberNode(line, Float.parseFloat(value));
    }

    // String literal
    if (check(TokenType.STRING)) {
      String value = advance().value;
      return new StringNode(line, value);
    }

    // Identifier
    if (check(TokenType.IDENTIFIER)) {
      String name = advance().value;
      return new IdentifierNode(line, name);
    }

    // Parenthesized expression
    if (check(TokenType.LPAREN)) {
      advance();
      ASTNode expr = parseExpression();
      expect(TokenType.RPAREN, "Expected ')' after expression");
      return expr;
    }

    // Error - unexpected token
    Token tok = current();
    println("Parse error at line " + tok.line + ": Unexpected token " + tok.type);
    advance();  // Skip the bad token
    return new StringNode(line, "ERROR");
  }

  // ===========================================
  // Helper Methods
  // ===========================================

  // Get current token
  Token current() {
    if (pos >= tokens.size()) {
      return tokens.get(tokens.size() - 1);  // Return EOF
    }
    return tokens.get(pos);
  }

  // Get next token (for lookahead)
  Token peek() {
    if (pos + 1 >= tokens.size()) {
      return tokens.get(tokens.size() - 1);
    }
    return tokens.get(pos + 1);
  }

  // Advance and return the previous token
  Token advance() {
    if (!isAtEnd()) pos++;
    return tokens.get(pos - 1);
  }

  // Check if current token matches a type
  boolean check(TokenType type) {
    return current().type == type;
  }

  // Check if next token matches a type
  boolean checkNext(TokenType type) {
    return peek().type == type;
  }

  // Match and consume if current token matches
  boolean match(TokenType type) {
    if (check(type)) {
      advance();
      return true;
    }
    return false;
  }

  // Expect a token type, error if not found
  Token expect(TokenType type, String message) {
    if (check(type)) {
      return advance();
    }
    println("Parse error at line " + current().line + ": " + message + " (got " + current().type + ")");
    return current();
  }

  // Check if we're at end of tokens
  boolean isAtEnd() {
    return current().type == TokenType.EOF;
  }

  // Skip newline tokens
  void skipNewlines() {
    while (check(TokenType.NEWLINE)) {
      advance();
    }
  }

  // Skip optional newline
  void skipOptionalNewline() {
    if (check(TokenType.NEWLINE)) {
      advance();
    }
  }
}
