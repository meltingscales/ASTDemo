# vulnerable.py - Contains security vulnerabilities!
# This file demonstrates tainted data flowing to dangerous sinks

# VULNERABILITY 1: Code Injection via eval()
# User input flows directly to eval - very dangerous!
user_code = input("Enter expression: ")
eval(user_code)

# VULNERABILITY 2: Path Traversal via open()
# User controls the filename - could access any file!
filename = input("Enter filename: ")
open(filename)

# VULNERABILITY 3: Command Injection via os.system()
# User input in shell commands - critical vulnerability!
command = input("Enter command: ")
os.system(command)

# VULNERABILITY 4: SSRF via requests.get()
# User controls URL - could access internal services!
target_url = input("Enter URL: ")
requests.get(target_url)
