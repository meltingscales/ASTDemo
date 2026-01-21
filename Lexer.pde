// ===========================================
// Lexer (Tokenizer) for Mini-Python
// ===========================================
// Converts source code text into a stream of tokens
// Each token represents a meaningful unit of the language

// Token types
enum TokenType {
  // Literals
  IDENTIFIER,   // variable names: x, my_var, etc.
  NUMBER,       // 42, 3.14
  STRING,       // "hello", 'world'

  // Keywords
  IF,           // if
  ELSE,         // else
  WHILE,        // while
  TRUE,         // True
  FALSE,        // False
  AND,          // and
  OR,           // or
  NOT,          // not

  // Operators
  EQUALS,       // =
  PLUS,         // +
  MINUS,        // -
  STAR,         // *
  SLASH,        // /
  EQ,           // ==
  NE,           // !=
  LT,           // <
  GT,           // >
  LE,           // <=
  GE,           // >=
  DOT,          // .

  // Delimiters
  LPAREN,       // (
  RPAREN,       // )
  LBRACKET,     // [
  RBRACKET,     // ]
  COMMA,        // ,
  COLON,        // :

  // Structure
  NEWLINE,      // end of line
  INDENT,       // increase in indentation
  DEDENT,       // decrease in indentation

  // Special
  EOF           // end of file
}

// A single token with its type, value, and position
class Token {
  TokenType type;
  String value;
  int line;
  int column;

  Token(TokenType type, String value, int line, int column) {
    this.type = type;
    this.value = value;
    this.line = line;
    this.column = column;
  }

  String toString() {
    return type + "(" + value + ") at " + line + ":" + column;
  }
}

// ===========================================
// The Lexer Class
// ===========================================
class Lexer {
  String source;
  int pos;
  int line;
  int column;
  ArrayList<Integer> indentStack;  // Track indentation levels

  // Keywords lookup
  HashMap<String, TokenType> keywords;

  Lexer(String source) {
    this.source = source;
    this.pos = 0;
    this.line = 1;
    this.column = 1;
    this.indentStack = new ArrayList<Integer>();
    this.indentStack.add(0);  // Start with indentation level 0

    // Initialize keywords
    keywords = new HashMap<String, TokenType>();
    keywords.put("if", TokenType.IF);
    keywords.put("else", TokenType.ELSE);
    keywords.put("while", TokenType.WHILE);
    keywords.put("True", TokenType.TRUE);
    keywords.put("False", TokenType.FALSE);
    keywords.put("and", TokenType.AND);
    keywords.put("or", TokenType.OR);
    keywords.put("not", TokenType.NOT);
  }

  // Tokenize the entire source code
  ArrayList<Token> tokenize() {
    ArrayList<Token> tokens = new ArrayList<Token>();
    boolean atLineStart = true;

    while (pos < source.length()) {
      // Handle indentation at the start of a line
      if (atLineStart) {
        ArrayList<Token> indentTokens = handleIndentation();
        tokens.addAll(indentTokens);
        atLineStart = false;
      }

      char c = current();

      // Skip spaces (but not at line start - that's indentation)
      if (c == ' ' || c == '\t') {
        advance();
        continue;
      }

      // Comments - skip to end of line
      if (c == '#') {
        while (pos < source.length() && current() != '\n') {
          advance();
        }
        continue;
      }

      // Newlines
      if (c == '\n') {
        tokens.add(new Token(TokenType.NEWLINE, "\\n", line, column));
        advance();
        atLineStart = true;
        continue;
      }

      // Skip carriage returns (Windows line endings)
      if (c == '\r') {
        advance();
        continue;
      }

      // Strings
      if (c == '"' || c == '\'') {
        tokens.add(readString());
        continue;
      }

      // Numbers
      if (isDigit(c)) {
        tokens.add(readNumber());
        continue;
      }

      // Identifiers and keywords
      if (isAlpha(c) || c == '_') {
        tokens.add(readIdentifier());
        continue;
      }

      // Two-character operators
      if (pos + 1 < source.length()) {
        String two = "" + c + source.charAt(pos + 1);
        if (two.equals("==")) {
          tokens.add(new Token(TokenType.EQ, "==", line, column));
          advance(); advance();
          continue;
        }
        if (two.equals("!=")) {
          tokens.add(new Token(TokenType.NE, "!=", line, column));
          advance(); advance();
          continue;
        }
        if (two.equals("<=")) {
          tokens.add(new Token(TokenType.LE, "<=", line, column));
          advance(); advance();
          continue;
        }
        if (two.equals(">=")) {
          tokens.add(new Token(TokenType.GE, ">=", line, column));
          advance(); advance();
          continue;
        }
      }

      // Single-character tokens
      Token single = readSingleChar(c);
      if (single != null) {
        tokens.add(single);
        advance();
        continue;
      }

      // Unknown character - skip it
      println("Warning: Unknown character '" + c + "' at line " + line);
      advance();
    }

    // Add any remaining DEDENTs at end of file
    while (indentStack.size() > 1) {
      indentStack.remove(indentStack.size() - 1);
      tokens.add(new Token(TokenType.DEDENT, "", line, column));
    }

    tokens.add(new Token(TokenType.EOF, "", line, column));
    return tokens;
  }

  // Handle indentation changes
  ArrayList<Token> handleIndentation() {
    int indent = 0;
    int startPos = pos;

    // Count leading spaces/tabs
    while (pos < source.length()) {
      char c = current();
      if (c == ' ') {
        indent++;
        advance();
      } else if (c == '\t') {
        indent += 4;  // Treat tabs as 4 spaces
        advance();
      } else {
        break;
      }
    }

    // Skip blank lines and comment-only lines
    if (pos < source.length() && (current() == '\n' || current() == '#')) {
      return new ArrayList<Token>();
    }

    ArrayList<Token> tokens = new ArrayList<Token>();
    int currentIndent = indentStack.get(indentStack.size() - 1);

    if (indent > currentIndent) {
      // Indent increased
      indentStack.add(indent);
      tokens.add(new Token(TokenType.INDENT, "", line, 1));
    } else if (indent < currentIndent) {
      // Indent decreased - may need multiple DEDENTs
      while (indentStack.size() > 1 && indent < indentStack.get(indentStack.size() - 1)) {
        indentStack.remove(indentStack.size() - 1);
        tokens.add(new Token(TokenType.DEDENT, "", line, 1));
      }
    }

    return tokens;
  }

  // Read a string literal
  Token readString() {
    int startLine = line;
    int startCol = column;
    char quote = current();
    advance();  // Skip opening quote

    StringBuilder sb = new StringBuilder();
    while (pos < source.length() && current() != quote) {
      if (current() == '\\' && pos + 1 < source.length()) {
        // Handle escape sequences
        advance();
        char escaped = current();
        switch (escaped) {
          case 'n': sb.append('\n'); break;
          case 't': sb.append('\t'); break;
          case '\\': sb.append('\\'); break;
          case '"': sb.append('"'); break;
          case '\'': sb.append('\''); break;
          default: sb.append(escaped);
        }
      } else {
        sb.append(current());
      }
      advance();
    }
    advance();  // Skip closing quote

    return new Token(TokenType.STRING, sb.toString(), startLine, startCol);
  }

  // Read a number literal
  Token readNumber() {
    int startLine = line;
    int startCol = column;
    StringBuilder sb = new StringBuilder();

    while (pos < source.length() && (isDigit(current()) || current() == '.')) {
      sb.append(current());
      advance();
    }

    return new Token(TokenType.NUMBER, sb.toString(), startLine, startCol);
  }

  // Read an identifier or keyword
  Token readIdentifier() {
    int startLine = line;
    int startCol = column;
    StringBuilder sb = new StringBuilder();

    while (pos < source.length() && (isAlphaNumeric(current()) || current() == '_')) {
      sb.append(current());
      advance();
    }

    String text = sb.toString();

    // Check if it's a keyword
    if (keywords.containsKey(text)) {
      return new Token(keywords.get(text), text, startLine, startCol);
    }

    return new Token(TokenType.IDENTIFIER, text, startLine, startCol);
  }

  // Read single-character tokens
  Token readSingleChar(char c) {
    switch (c) {
      case '=': return new Token(TokenType.EQUALS, "=", line, column);
      case '+': return new Token(TokenType.PLUS, "+", line, column);
      case '-': return new Token(TokenType.MINUS, "-", line, column);
      case '*': return new Token(TokenType.STAR, "*", line, column);
      case '/': return new Token(TokenType.SLASH, "/", line, column);
      case '<': return new Token(TokenType.LT, "<", line, column);
      case '>': return new Token(TokenType.GT, ">", line, column);
      case '.': return new Token(TokenType.DOT, ".", line, column);
      case '(': return new Token(TokenType.LPAREN, "(", line, column);
      case ')': return new Token(TokenType.RPAREN, ")", line, column);
      case '[': return new Token(TokenType.LBRACKET, "[", line, column);
      case ']': return new Token(TokenType.RBRACKET, "]", line, column);
      case ',': return new Token(TokenType.COMMA, ",", line, column);
      case ':': return new Token(TokenType.COLON, ":", line, column);
      default: return null;
    }
  }

  // Helper: get current character
  char current() {
    return source.charAt(pos);
  }

  // Helper: advance to next character
  void advance() {
    if (current() == '\n') {
      line++;
      column = 1;
    } else {
      column++;
    }
    pos++;
  }

  // Helper: check if character is a digit
  boolean isDigit(char c) {
    return c >= '0' && c <= '9';
  }

  // Helper: check if character is alphabetic
  boolean isAlpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  }

  // Helper: check if character is alphanumeric
  boolean isAlphaNumeric(char c) {
    return isAlpha(c) || isDigit(c);
  }
}
