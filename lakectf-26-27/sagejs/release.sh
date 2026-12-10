#!/bin/bash
set -e

NAME=sagejs
CWD="$(cd "$(dirname "$0")" && pwd)"
cd "$CWD"

rm -f "${NAME}_full.zip" "${NAME}_handout.zip"

# Prepare zip directory
tmp="$(mktemp -d)"
dir="$tmp/$NAME"
mkdir "$dir"
cp -r README.md admin-bot.test.ts admin-bot.ts Dockerfile docker-compose.yml run-admin-bot.ts scorer solve src "$dir"
cd "$tmp"  # write relative paths in zip
zip -r "$CWD/${NAME}_full.zip" "$NAME"

# Hide deployment and solution files from the handout
rm -r "$dir/README.md" "$dir/admin-bot.test.ts" "$dir/admin-bot.ts" "$dir/run-admin-bot.ts" "$dir/scorer" "$dir/solve"
zip -r "$CWD/${NAME}_handout.zip" "$NAME"

# Cleanup
rm -r "$tmp"
cd "$CWD"

echo "Release files created:"
ls -lh "${NAME}_full.zip" "${NAME}_handout.zip"
