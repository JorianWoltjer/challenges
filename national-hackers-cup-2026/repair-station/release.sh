#!/bin/bash
set -euo pipefail

NAME=repair-station
CWD="$(cd "$(dirname "$0")" && pwd)"
cd "$CWD"

rm -f "${NAME}_full.zip" "${NAME}_handout.zip"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
dir="$tmp/$NAME"
mkdir "$dir"

cp -r README.md app.py docker-compose.yml Dockerfile entrypoint.sh flag.txt requirements.txt solve static templates "$dir"
find "$dir" -type d \( -name __pycache__ -o -name .venv -o -name venv \) -prune -exec rm -rf {} +
find "$dir" -type f \( -name '*.pyc' -o -name '*.pyo' -o -name uv.lock \) -delete
cd "$tmp"
zip -qr "$CWD/${NAME}_full.zip" "$NAME"

rm -r "$dir/README.md" "$dir/solve"
printf '%s\n' 'NHC{f4k3_fl4g_f0r_t3st1ng}' > "$dir/flag.txt"
sed -i 's/FLAG: ".*"/FLAG: "NHC{f4k3_fl4g_f0r_t3st1ng}"/' "$dir/docker-compose.yml"
zip -qr "$CWD/${NAME}_handout.zip" "$NAME"

echo "Release files created:"
ls -lh "$CWD/${NAME}_full.zip" "$CWD/${NAME}_handout.zip"
