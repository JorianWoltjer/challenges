#!/bin/bash
set -euo pipefail

NAME=password-panel
CWD="$(cd "$(dirname "$0")" && pwd)"
cd "$CWD"

rm -f "${NAME}_full.zip" "${NAME}_handout.zip"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
dir="$tmp/$NAME"
mkdir "$dir"

cp -r .dockerignore README.md Dockerfile build-windows.sh build.sh docker-compose.yml flag.txt gen.py requirements.txt solve src "$dir"
find "$dir" -type d \( -name __pycache__ -o -name .venv -o -name venv \) -prune -exec rm -rf {} +
find "$dir" -type f \( -name '*.pyc' -o -name '*.pyo' -o -name uv.lock \) -delete
cd "$tmp"
zip -qr "$CWD/${NAME}_full.zip" "$NAME"

build="$tmp/build"
mkdir "$build"
cp -r "$CWD"/.dockerignore "$CWD"/Dockerfile "$CWD"/build-windows.sh "$CWD"/build.sh "$CWD"/docker-compose.yml \
    "$CWD"/flag.txt "$CWD"/gen.py "$CWD"/requirements.txt "$CWD"/src "$build"
docker compose -f "$build/docker-compose.yml" run --rm --build compile
docker compose -f "$build/docker-compose.yml" --profile windows run --rm compile-windows

rm -rf "$dir"
mkdir "$dir"
cp "$build/dist/main" "$build/dist/main.exe" "$dir"
zip -qr "$CWD/${NAME}_handout.zip" "$NAME"

echo "Release files created:"
ls -lh "$CWD/${NAME}_full.zip" "$CWD/${NAME}_handout.zip"
