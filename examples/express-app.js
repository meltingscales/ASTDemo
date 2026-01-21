/**
 * express-app.js - Realistic Express.js vulnerabilities
 *
 * Common security issues in web applications:
 * - SQL Injection
 * - XSS (Cross-Site Scripting)
 * - Command Injection
 * - Path Traversal
 */

const express = require('express');
const fs = require('fs');
const child_process = require('child_process');

const app = express();

// VULNERABILITY: Reflected XSS (CWE-79)
// User input directly in response
app.get('/greet', (req, res) => {
  const name = req.query.name;
  res.send('<h1>Hello, ' + name + '</h1>');
});

// VULNERABILITY: Path Traversal (CWE-22)
// User controls file path
app.get('/file', (req, res) => {
  const filename = req.query.path;
  const content = fs.readFileSync(filename);
  res.send(content);
});

// VULNERABILITY: Command Injection (CWE-78)
// User input in shell command
app.get('/ping', (req, res) => {
  const host = req.query.host;
  child_process.exec('ping -c 1 ' + host, (err, stdout) => {
    res.send(stdout);
  });
});

// VULNERABILITY: Code Injection (CWE-94)
// User input evaluated as code
app.get('/calc', (req, res) => {
  const expr = req.query.expression;
  const result = eval(expr);
  res.send('Result: ' + result);
});

// VULNERABILITY: SSRF (CWE-918)
// User controls fetch URL
app.get('/proxy', (req, res) => {
  const url = req.query.url;
  fetch(url)
    .then(r => r.text())
    .then(body => res.send(body));
});

// SAFE: Sanitized input
app.get('/safe-calc', (req, res) => {
  const num = parseInt(req.query.num);  // Sanitized!
  const result = num * 2;
  res.send('Result: ' + result);
});

app.listen(3000);
