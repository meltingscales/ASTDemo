/**
 * propagation.js - Demonstrates taint propagation
 *
 * Shows how taint flows through:
 * - Variable assignments
 * - String concatenation
 * - Template literals
 * - Function calls
 */

const child_process = require('child_process');
const fs = require('fs');

// TAINT SOURCE: User input from command line
const userInput = process.argv[2];

// Taint propagates through assignment
const copied = userInput;

// Taint propagates through string concatenation
const prefixed = 'prefix_' + userInput;
const suffixed = userInput + '_suffix';
const both = 'start_' + userInput + '_end';

// Taint propagates through template literals
const templated = `Value is: ${userInput}`;

// Taint propagates through multiple hops
const step1 = userInput;
const step2 = step1;
const step3 = step2;
const step4 = 'cmd: ' + step3;

// VULNERABILITY: Tainted data reaches sink after propagation
child_process.exec(step4);

// Another propagation example with file paths
const baseDir = process.argv[3];
const subDir = baseDir + '/config';
const configFile = subDir + '/settings.json';

// VULNERABILITY: Path traversal through propagated path
fs.readFileSync(configFile);
