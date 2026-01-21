/**
 * Main Application
 *
 * Ties together:
 * - Acorn (parser)
 * - TaintAnalyzer (security analysis)
 * - ASTVisualizer (D3.js rendering)
 */

// Global instances
let visualizer;
let analyzer;

// Example code snippets
const examples = {
  safe: `// safe.js - No vulnerabilities
// All data is hardcoded, no user input reaches dangerous functions

const filename = "config.json";
const data = fs.readFileSync(filename);

const url = "https://api.example.com/data";
fetch(url);

const x = 10;
const y = 20;
console.log(x + y);`,

  vulnerable: `// vulnerable.js - Multiple security vulnerabilities!
// User input flows directly to dangerous sinks

const userInput = process.argv[2];

// Command Injection - user controls shell command
child_process.exec(userInput);

// Code Injection - user controls evaluated code
eval(userInput);

// Path Traversal - user controls file path
fs.readFileSync(userInput);

// SSRF - user controls request URL
fetch(userInput);`,

  injection: `// injection.js - Code and Command Injection
const express = require('express');
const app = express();

app.get('/run', (req, res) => {
  // User input from query parameter
  const code = req.query.code;

  // VULNERABILITY: Code Injection
  // User-controlled string passed to eval()
  const result = eval(code);

  res.send(result);
});

app.get('/exec', (req, res) => {
  const cmd = req.query.cmd;

  // VULNERABILITY: Command Injection
  // User-controlled string passed to exec()
  child_process.exec(cmd, (err, stdout) => {
    res.send(stdout);
  });
});`,

  xss: `// xss.js - Cross-Site Scripting vulnerabilities
const express = require('express');
const app = express();

app.get('/profile', (req, res) => {
  // User input from query parameter
  const name = req.query.name;

  // VULNERABILITY: Reflected XSS
  // User input directly in response without encoding
  res.send('<h1>Hello, ' + name + '</h1>');
});

app.get('/search', (req, res) => {
  const query = req.query.q;

  // VULNERABILITY: DOM-based XSS pattern
  // Tainted data flows to HTML response
  const html = \`
    <html>
      <body>
        <h1>Search results for: \${query}</h1>
      </body>
    </html>
  \`;

  res.send(html);
});`
};

/**
 * Initialize the application
 */
function init() {
  analyzer = new TaintAnalyzer();
  visualizer = new ASTVisualizer('ast-container');

  // Load default example
  loadExample('vulnerable');

  console.log('SAST Visualizer initialized');
  console.log('Using Acorn parser version:', acorn.version);
}

/**
 * Load an example into the editor
 */
function loadExample(name) {
  const code = examples[name];
  if (code) {
    document.getElementById('code-editor').value = code;
    analyze();
  }
}

/**
 * Main analyze function - parse, analyze, visualize
 */
function analyze() {
  const code = document.getElementById('code-editor').value;

  if (!code.trim()) {
    showError('Please enter some code to analyze');
    return;
  }

  try {
    console.log('\n=== Starting Analysis ===');

    // Step 1: Parse with Acorn
    console.log('Step 1: Parsing with Acorn...');
    const ast = acorn.parse(code, {
      ecmaVersion: 2022,
      sourceType: 'module',
      locations: true,  // Include line/column info
      allowHashBang: true,
      allowAwaitOutsideFunction: true,
      allowReturnOutsideFunction: true,
    });

    console.log('AST:', ast);
    console.log(`Parsed ${ast.body.length} top-level statements`);

    // Step 2: Taint Analysis
    console.log('\nStep 2: Running taint analysis...');
    const results = analyzer.analyze(ast);

    console.log('Tainted variables:', results.taintedVars);
    console.log('Vulnerabilities found:', results.vulnerabilities.length);

    // Step 3: Visualize
    console.log('\nStep 3: Rendering visualization...');
    visualizer.render(ast, results.annotations);

    // Step 4: Display findings
    displayFindings(results.vulnerabilities);

    console.log('=== Analysis Complete ===\n');

  } catch (error) {
    console.error('Analysis error:', error);
    showError(`Parse error: ${error.message}`);
  }
}

/**
 * Display vulnerability findings in the panel
 */
function displayFindings(vulnerabilities) {
  const container = document.getElementById('findings-list');
  const countSpan = document.getElementById('finding-count');

  if (vulnerabilities.length === 0) {
    container.innerHTML = '<div class="no-findings">No vulnerabilities detected</div>';
    countSpan.textContent = '';
    return;
  }

  countSpan.textContent = `${vulnerabilities.length} issue${vulnerabilities.length > 1 ? 's' : ''} found`;

  const severityEmoji = {
    critical: '🔴',
    high: '🟠',
    medium: '🟡',
    low: '🟢'
  };

  container.innerHTML = vulnerabilities.map(vuln => `
    <div class="finding">
      <span class="finding-icon">${severityEmoji[vuln.severity] || '⚠️'}</span>
      <div class="finding-content">
        <div class="finding-title">${vuln.type}</div>
        <div class="finding-location">
          Line ${vuln.location.line || '?'} • ${vuln.cwe} • ${vuln.severity}
        </div>
        <div class="finding-path">${vuln.path}</div>
      </div>
    </div>
  `).join('');
}

/**
 * Show error message
 */
function showError(message) {
  const container = document.getElementById('findings-list');
  container.innerHTML = `<div class="finding" style="border-color: #e74c3c;">
    <span class="finding-icon">❌</span>
    <div class="finding-content">
      <div class="finding-title">Error</div>
      <div class="finding-location">${message}</div>
    </div>
  </div>`;
}

// Initialize when DOM is ready
document.addEventListener('DOMContentLoaded', init);

// Make functions available globally for HTML onclick handlers
window.analyze = analyze;
window.loadExample = loadExample;
