#!/bin/bash
set -euo pipefail

NAME=what-the-browser-doing
CWD="$(cd "$(dirname "$0")" && pwd)"
cd "$CWD"

rm -f "${NAME}_full.zip" "${NAME}_handout.zip"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
dir="$tmp/$NAME"
mkdir "$dir"

cp -r .dockerignore README.md app.py docker-compose.yml Dockerfile gen.py js requirements.txt solve templates "$dir"
find "$dir" -type d \( -name __pycache__ -o -name .venv -o -name venv \) -prune -exec rm -rf {} +
find "$dir" -type f \( -name '*.pyc' -o -name '*.pyo' -o -name uv.lock \) -delete
cd "$tmp"
zip -qr "$CWD/${NAME}_full.zip" "$NAME"

rm -rf "$dir"
mkdir "$dir"
cat > "$dir/README.md" <<'EOF'
# What the Browser Doin'?

What the **~~dog~~ browser** doin'?

This challenge was presented as a black-box web application without a source
handout.
EOF
zip -qr "$CWD/${NAME}_handout.zip" "$NAME"

echo "Release files created:"
ls -lh "$CWD/${NAME}_full.zip" "$CWD/${NAME}_handout.zip"
