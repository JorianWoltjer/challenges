#!/bin/bash
set -e

NAME=something
CWD="$(cd "$(dirname "$0")" && pwd)"
cd "$CWD"

rm -f "${NAME}_full.zip" "${NAME}_handout.zip"

# Prepare zip directory
tmp="$(mktemp -d)"
dir="$tmp/$NAME"
mkdir "$dir"
cp -r README.md admin-bot.ts Dockerfile docker-compose.yml index.js package.json package-lock.json public solve views "$dir"
cd "$tmp"  # write relative paths in zip
zip -r "$CWD/${NAME}_full.zip" "$NAME"

# Hide deployment and solution files from the handout
rm -r "$dir/README.md" "$dir/admin-bot.ts" "$dir/solve"
sed -i 's/FLAG: ".*"/FLAG: "EPFL{f4k3_fl4g_f0r_t3st1ng}"/' "$dir/docker-compose.yml"
zip -r "$CWD/${NAME}_handout.zip" "$NAME"

# Cleanup
rm -r "$tmp"
cd "$CWD"

echo "Release files created:"
ls -lh "${NAME}_full.zip" "${NAME}_handout.zip"
