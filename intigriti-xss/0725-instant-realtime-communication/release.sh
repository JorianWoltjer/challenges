#!/bin/bash
set -euo pipefail

NAME=irc
CWD="$(cd "$(dirname "$0")" && pwd)"
cd "$CWD"

rm -f "${NAME}_full.zip" "${NAME}_handout.zip"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
dir="$tmp/$NAME"
mkdir "$dir"

cp -r .dockerignore README.md app docker-compose.dummy.yml docker-compose.yml Dockerfile solve "$dir"
find "$dir" -type d \( -name node_modules -o -name __pycache__ -o -name .venv -o -name venv \) -prune -exec rm -rf {} +
find "$dir" -type f \( -name '*.pyc' -o -name '*.pyo' -o -name 'irc.zip' \) -delete

cd "$tmp"
zip -qr "$CWD/${NAME}_full.zip" "$NAME"

rm -rf "$dir/README.md" "$dir/solve" "$dir/docker-compose.yml"
sed -i '/sed -i/d' "$dir/Dockerfile"
sed -i '\|mv /tmp/irc/docker-compose\.dummy|d' "$dir/Dockerfile"
sed -i 's/docker-compose\.dummy\.yml/docker-compose.yml/g' "$dir/Dockerfile"
mv "$dir/docker-compose.dummy.yml" "$dir/docker-compose.yml"
zip -qr "$CWD/${NAME}_handout.zip" "$NAME"

echo "Release files created:"
ls -lh "$CWD/${NAME}_full.zip" "$CWD/${NAME}_handout.zip"
