/**
 * safe.js - No vulnerabilities
 *
 * This file demonstrates SAFE code patterns:
 * - All sensitive operations use hardcoded/validated values
 * - No user input reaches dangerous sinks
 */

const fs = require('fs');
const path = require('path');

// SAFE: Hardcoded filename - no user input
const configFile = 'config.json';
const config = fs.readFileSync(configFile, 'utf8');

// SAFE: Computed but not from user input
const logDir = path.join(__dirname, 'logs');
const logFile = path.join(logDir, 'app.log');

// SAFE: URL is hardcoded
const API_URL = 'https://api.example.com/data';
fetch(API_URL)
  .then(res => res.json())
  .then(data => console.log(data));

// SAFE: Values are literals
const x = 10;
const y = 20;
const sum = x + y;
console.log('Sum:', sum);

// SAFE: Even with string concatenation, sources are safe
const greeting = 'Hello, ' + 'World';
console.log(greeting);
