#!/bin/bash
set -euo pipefail

NAME=enigma
CWD="$(cd "$(dirname "$0")" && pwd)"
cd "$CWD"

rm -f "${NAME}_full.zip" "${NAME}_handout.zip"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
dir="$tmp/$NAME"
mkdir "$dir"

cp -r README.md Dockerfile docker-compose.yml KeyPage.jpg enigma.mp3 solve "$dir"
find "$dir" -type d \( -name __pycache__ -o -name .venv -o -name venv \) -prune -exec rm -rf {} +
find "$dir" -type f \( -name '*.pyc' -o -name '*.pyo' -o -name uv.lock \) -delete
cd "$tmp"
zip -qr "$CWD/${NAME}_full.zip" "$NAME"

rm -r "$dir/README.md" "$dir/Dockerfile" "$dir/docker-compose.yml" "$dir/solve"
zip -qr "$CWD/${NAME}_handout.zip" "$NAME"

echo "Release files created:"
ls -lh "$CWD/${NAME}_full.zip" "$CWD/${NAME}_handout.zip"
