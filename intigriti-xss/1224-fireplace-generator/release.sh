#!/bin/bash
set -e

NAME=fireplace-generator
CWD="$(pwd)"

rm -rf "${NAME}_full.zip"

# Prepare zip directory
tmp="$(mktemp -d)"
dir="$tmp/$NAME"
mkdir "$dir"
cp -r README.md src Dockerfile docker-compose.yml solve "$dir"
cd "$tmp"  # write relative paths in zip
zip -r "$CWD/${NAME}_full.zip" "$NAME"

# Cleanup
rm -rf "$tmp"
cd "$CWD"

echo "Release files created:"
ls -lh "${NAME}_full.zip"
