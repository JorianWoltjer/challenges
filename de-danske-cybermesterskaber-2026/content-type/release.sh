#!/bin/bash
set -e

NAME=content-type
CWD="$(cd "$(dirname "$0")" && pwd)"
cd "$CWD"

rm -f "${NAME}_full.zip" "${NAME}_handout.zip"

# Prepare zip directory
tmp="$(mktemp -d)"
dir="$tmp/$NAME"
mkdir "$dir"
cp -r README.md app docker-compose.yml Dockerfile requirements.txt solve "$dir"
cd "$tmp"  # write relative paths in zip
zip -r "$CWD/${NAME}_full.zip" "$NAME"

# Hide solution files and replace the real flag in the handout
rm -r "$dir/README.md" "$dir/solve"
sed -i 's/FLAG: ".*"/FLAG: "CTF{f4k3_fl4g_f0r_t3st1ng}"/' "$dir/docker-compose.yml"
zip -r "$CWD/${NAME}_handout.zip" "$NAME"

# Cleanup
rm -r "$tmp"
cd "$CWD"

echo "Release files created:"
ls -lh "${NAME}_full.zip" "${NAME}_handout.zip"
