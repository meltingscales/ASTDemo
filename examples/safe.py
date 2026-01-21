# safe.py - No vulnerabilities
# This file shows code that is secure because
# no tainted (user-controlled) data reaches dangerous sinks

# These are hardcoded values - safe!
filename = "data.txt"
url = "https://api.example.com/data"
command = "ls"

# Opening a file with a hardcoded path is safe
open(filename)

# Making HTTP requests to known URLs is safe
requests.get(url)

# Safe operations with hardcoded values
name = "Alice"
greeting = "Hello, " + name
print(greeting)

# Math with literals is safe
x = 10
y = 20
result = x + y
print(result)
