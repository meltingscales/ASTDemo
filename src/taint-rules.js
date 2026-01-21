/**
 * Taint Rules Configuration
 *
 * Defines what constitutes:
 * - SOURCES: Where untrusted data enters the program
 * - SINKS: Dangerous operations that shouldn't receive tainted data
 * - SANITIZERS: Functions that clean/validate data
 */

const TaintRules = {
  /**
   * Taint Sources - Functions/properties that return untrusted data
   * Format: { pattern, type, description }
   */
  sources: [
    // User Input
    { pattern: 'process.argv', type: 'CommandLine', description: 'Command line arguments' },
    { pattern: 'process.env', type: 'Environment', description: 'Environment variables' },

    // HTTP Request (Express-style)
    { pattern: 'req.query', type: 'HTTPInput', description: 'URL query parameters' },
    { pattern: 'req.body', type: 'HTTPInput', description: 'Request body data' },
    { pattern: 'req.params', type: 'HTTPInput', description: 'URL path parameters' },
    { pattern: 'req.headers', type: 'HTTPInput', description: 'HTTP headers' },
    { pattern: 'req.cookies', type: 'HTTPInput', description: 'Cookie values' },

    // File System
    { pattern: 'fs.readFileSync', type: 'FileRead', description: 'File contents' },
    { pattern: 'fs.readFile', type: 'FileRead', description: 'File contents (async)' },

    // Network
    { pattern: 'fetch', type: 'NetworkInput', description: 'Fetch response' },

    // Browser (if analyzing browser JS)
    { pattern: 'prompt', type: 'UserInput', description: 'User prompt input' },
    { pattern: 'location.search', type: 'URLInput', description: 'URL query string' },
    { pattern: 'location.hash', type: 'URLInput', description: 'URL hash fragment' },
    { pattern: 'document.cookie', type: 'CookieInput', description: 'Cookie data' },
  ],

  /**
   * Taint Sinks - Dangerous functions that shouldn't receive tainted data
   * Format: { pattern, vulnType, severity, description, cwe }
   */
  sinks: [
    // Code Execution
    {
      pattern: 'eval',
      vulnType: 'Code Injection',
      severity: 'critical',
      description: 'Executes string as JavaScript code',
      cwe: 'CWE-94'
    },
    {
      pattern: 'Function',
      vulnType: 'Code Injection',
      severity: 'critical',
      description: 'Creates function from string',
      cwe: 'CWE-94'
    },
    {
      pattern: 'vm.runInContext',
      vulnType: 'Code Injection',
      severity: 'critical',
      description: 'Executes code in VM context',
      cwe: 'CWE-94'
    },

    // Command Injection
    {
      pattern: 'child_process.exec',
      vulnType: 'Command Injection',
      severity: 'critical',
      description: 'Executes shell command',
      cwe: 'CWE-78'
    },
    {
      pattern: 'child_process.execSync',
      vulnType: 'Command Injection',
      severity: 'critical',
      description: 'Executes shell command synchronously',
      cwe: 'CWE-78'
    },
    {
      pattern: 'child_process.spawn',
      vulnType: 'Command Injection',
      severity: 'high',
      description: 'Spawns a new process',
      cwe: 'CWE-78'
    },

    // Path Traversal
    {
      pattern: 'fs.readFile',
      vulnType: 'Path Traversal',
      severity: 'high',
      description: 'Reads file from filesystem',
      cwe: 'CWE-22'
    },
    {
      pattern: 'fs.readFileSync',
      vulnType: 'Path Traversal',
      severity: 'high',
      description: 'Reads file synchronously',
      cwe: 'CWE-22'
    },
    {
      pattern: 'fs.writeFile',
      vulnType: 'Arbitrary File Write',
      severity: 'critical',
      description: 'Writes to filesystem',
      cwe: 'CWE-22'
    },
    {
      pattern: 'fs.writeFileSync',
      vulnType: 'Arbitrary File Write',
      severity: 'critical',
      description: 'Writes to filesystem synchronously',
      cwe: 'CWE-22'
    },
    {
      pattern: 'fs.unlink',
      vulnType: 'Arbitrary File Delete',
      severity: 'critical',
      description: 'Deletes file from filesystem',
      cwe: 'CWE-22'
    },

    // SQL Injection (common patterns)
    {
      pattern: 'query',
      vulnType: 'SQL Injection',
      severity: 'critical',
      description: 'Database query execution',
      cwe: 'CWE-89'
    },
    {
      pattern: 'execute',
      vulnType: 'SQL Injection',
      severity: 'critical',
      description: 'Database statement execution',
      cwe: 'CWE-89'
    },

    // XSS (Cross-Site Scripting)
    {
      pattern: 'innerHTML',
      vulnType: 'Cross-Site Scripting (XSS)',
      severity: 'high',
      description: 'Sets HTML content directly',
      cwe: 'CWE-79'
    },
    {
      pattern: 'document.write',
      vulnType: 'Cross-Site Scripting (XSS)',
      severity: 'high',
      description: 'Writes HTML to document',
      cwe: 'CWE-79'
    },
    {
      pattern: 'res.send',
      vulnType: 'Cross-Site Scripting (XSS)',
      severity: 'medium',
      description: 'Sends response to client (may contain user data)',
      cwe: 'CWE-79'
    },

    // Server-Side Request Forgery (SSRF)
    {
      pattern: 'fetch',
      vulnType: 'Server-Side Request Forgery (SSRF)',
      severity: 'high',
      description: 'Makes HTTP request to URL',
      cwe: 'CWE-918'
    },
    {
      pattern: 'axios.get',
      vulnType: 'Server-Side Request Forgery (SSRF)',
      severity: 'high',
      description: 'Makes HTTP GET request',
      cwe: 'CWE-918'
    },
    {
      pattern: 'axios.post',
      vulnType: 'Server-Side Request Forgery (SSRF)',
      severity: 'high',
      description: 'Makes HTTP POST request',
      cwe: 'CWE-918'
    },
    {
      pattern: 'http.request',
      vulnType: 'Server-Side Request Forgery (SSRF)',
      severity: 'high',
      description: 'Makes HTTP request',
      cwe: 'CWE-918'
    },

    // Deserialization
    {
      pattern: 'JSON.parse',
      vulnType: 'Unsafe Deserialization',
      severity: 'medium',
      description: 'Parses JSON (may be used unsafely)',
      cwe: 'CWE-502'
    },
    {
      pattern: 'deserialize',
      vulnType: 'Unsafe Deserialization',
      severity: 'critical',
      description: 'Deserializes data',
      cwe: 'CWE-502'
    },
  ],

  /**
   * Sanitizers - Functions that clean data (removes taint)
   */
  sanitizers: [
    { pattern: 'parseInt', description: 'Converts to integer' },
    { pattern: 'parseFloat', description: 'Converts to float' },
    { pattern: 'Number', description: 'Converts to number' },
    { pattern: 'encodeURIComponent', description: 'URL encodes string' },
    { pattern: 'escape', description: 'Escapes string' },
    { pattern: 'sanitize', description: 'Generic sanitization' },
    { pattern: 'validate', description: 'Generic validation' },
    { pattern: 'DOMPurify.sanitize', description: 'HTML sanitization' },
  ],

  /**
   * Check if a call expression matches a source pattern
   */
  isSource(callName) {
    return this.sources.find(s => callName.includes(s.pattern) || callName === s.pattern);
  },

  /**
   * Check if a call expression matches a sink pattern
   */
  isSink(callName) {
    return this.sinks.find(s => callName.includes(s.pattern) || callName === s.pattern);
  },

  /**
   * Check if a call expression is a sanitizer
   */
  isSanitizer(callName) {
    return this.sanitizers.find(s => callName.includes(s.pattern) || callName === s.pattern);
  }
};
