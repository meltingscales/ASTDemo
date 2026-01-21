# complex.py - Shows taint propagation through operations
# Demonstrates how taint flows through string concatenation
# and variable assignments

# Taint source: user input
base_url = input("Enter base URL: ")

# Taint propagates through concatenation
api_endpoint = base_url + "/api/v1"
full_url = api_endpoint + "/users"

# VULNERABILITY: Tainted data reaches requests.get()
# Even though it went through multiple transformations,
# the taint is still tracked!
requests.get(full_url)

# Another example: file path construction
user_dir = input("Enter directory: ")
subpath = user_dir + "/config"
config_file = subpath + "/settings.json"

# VULNERABILITY: Path traversal through constructed path
open(config_file)

# Control flow example
flag = input("Enable debug? ")
if flag == "yes":
    debug_cmd = "echo " + flag
    # VULNERABILITY: Command injection in conditional
    os.system(debug_cmd)

# Loop example
counter = 0
while counter < 3:
    user_val = input("Enter value: ")
    # VULNERABILITY: eval in loop
    eval(user_val)
    counter = counter + 1

# Safe operation mixed in
safe_value = "hardcoded"
print(safe_value)
