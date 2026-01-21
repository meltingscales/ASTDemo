# justfile for Mini-Python SAST Visualizer
# Run commands with: just <command>

# Processing command (snap version)
processing := "/snap/bin/processing"

# Default recipe - show help
default:
    @just --list

# Run the Processing sketch
run:
    {{processing}} cli --sketch={{justfile_directory()}} --run

# Build the sketch (compile only, don't run)
build:
    {{processing}} cli --sketch={{justfile_directory()}} --build --force

# Run in presentation mode (fullscreen)
present:
    {{processing}} cli --sketch={{justfile_directory()}} --present

# Run with a specific example file
example FILE:
    @echo "Loading example: {{FILE}}"
    @cat examples/{{FILE}}.py
    @echo ""
    @echo "Starting visualizer..."
    {{processing}} cli --sketch={{justfile_directory()}} --run

# Show the safe example (no vulnerabilities)
safe:
    @echo "=== safe.py - No Vulnerabilities ==="
    @cat examples/safe.py
    @echo ""
    just run

# Show the vulnerable example (has vulnerabilities)
vulnerable:
    @echo "=== vulnerable.py - Has Vulnerabilities! ==="
    @cat examples/vulnerable.py
    @echo ""
    just run

# Show the complex example (taint propagation)
complex:
    @echo "=== complex.py - Taint Propagation ==="
    @cat examples/complex.py
    @echo ""
    just run

# List all example files
examples:
    @echo "Available examples:"
    @ls -1 examples/*.py | xargs -I{} basename {} .py

# Show the source code of an example
show FILE:
    @cat examples/{{FILE}}.py

# Create a new example file
new FILE:
    @echo "# {{FILE}}.py - Custom example" > examples/{{FILE}}.py
    @echo "# Add your Python code here" >> examples/{{FILE}}.py
    @echo "" >> examples/{{FILE}}.py
    @echo "Created examples/{{FILE}}.py"
    @echo "Edit it, then run: just run"

# Export the sketch as a standalone application
export:
    {{processing}} cli --sketch={{justfile_directory()}} --export --force

# Clean build artifacts
clean:
    rm -rf out/
    rm -rf application.linux*/
    rm -rf application.macos*/
    rm -rf application.windows*/

# Check if Processing is installed
check:
    @{{processing}} --version

# Open the sketch in Processing IDE (GUI)
ide:
    {{processing}} {{justfile_directory()}}
