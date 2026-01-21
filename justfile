# justfile for SAST Visualizer (JavaScript/D3.js version)
# Run commands with: just <command>

# Default recipe - show help
default:
    @just --list

# Serve the app locally (Python)
serve:
    @echo "Starting server at http://localhost:8000"
    @echo "Press Ctrl+C to stop"
    python3 -m http.server 8000

# Serve with live reload (requires: npm install -g live-server)
live:
    @echo "Starting live server at http://localhost:8080"
    live-server --port=8080

# Serve with Node.js http-server (requires: npm install -g http-server)
node-serve:
    @echo "Starting server at http://localhost:8080"
    http-server -p 8080 -c-1

# Open in default browser
open:
    xdg-open http://localhost:8000 || open http://localhost:8000

# Run server and open browser
run: serve

# List example files
examples:
    @echo "Example files in examples/:"
    @ls -1 examples/*.js

# Show an example file
show FILE:
    @cat examples/{{FILE}}.js

# Format JavaScript files (requires: npm install -g prettier)
format:
    prettier --write "src/*.js" "examples/*.js"

# Check for syntax errors
lint:
    @echo "Checking for syntax errors..."
    @for f in src/*.js examples/*.js; do \
        echo "Checking $$f"; \
        node --check "$$f" 2>&1 || true; \
    done

# Create a simple test
test:
    @echo "Opening in browser for manual testing..."
    @echo "Check the browser console for analysis output"
    just serve &
    sleep 1
    just open

# Clean generated files
clean:
    rm -rf node_modules/
    rm -f package-lock.json

# Initialize npm project (optional)
init:
    npm init -y
    npm install --save-dev prettier

# Show project structure
tree:
    @tree -I 'node_modules' --noreport || find . -type f -name "*.js" -o -name "*.html" -o -name "*.css" | grep -v node_modules

# Quick stats
stats:
    @echo "Files:"
    @wc -l src/*.js index.html style.css 2>/dev/null || true
    @echo ""
    @echo "Examples:"
    @wc -l examples/*.js 2>/dev/null || true
