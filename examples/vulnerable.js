/**
 * vulnerable.js - Multiple security vulnerabilities!
 *
 * This file demonstrates DANGEROUS code patterns where
 * user-controlled input flows directly to security-sensitive sinks.
 */

const fs = require('fs');
const child_process = require('child_process');

// TAINT SOURCE: Command line argument
const userInput = process.argv[2];

// VULNERABILITY 1: Command Injection (CWE-78)
// User input flows directly to shell execution
child_process.exec(userInput);

// VULNERABILITY 2: Code Injection (CWE-94)
// User input is executed as JavaScript code
eval(userInput);

// VULNERABILITY 3: Path Traversal (CWE-22)
// User controls the file path - could read /etc/passwd
const fileContent = fs.readFileSync(userInput);

// VULNERABILITY 4: SSRF (CWE-918)
// User controls the URL - could access internal services
fetch(userInput);

// VULNERABILITY 5: Arbitrary File Write (CWE-22)
// User controls where file is written
fs.writeFileSync(userInput, 'malicious content');
