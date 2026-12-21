#!/bin/sh
# Package the exact built CLI for the MCP registry. Fixed ZIP metadata makes the checksum reproducible.
set -eu
cd "$(dirname "$0")/.."
version=$(bun -e 'import { VERSION } from "./src/core/version.ts"; console.log(VERSION)')
output="$PWD/dist/borea-$version.mcpb"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp dist/cli.js "$stage/borea.mjs"
cd "$stage"
cat > manifest.json <<EOF
{
  "manifest_version": "0.3",
  "name": "borea",
  "version": "$version",
  "description": "Borea DevSecOps security checks for code and infrastructure",
  "author": { "name": "Borea" },
  "server": {
    "type": "node",
    "entry_point": "borea.mjs",
    "mcp_config": { "command": "node", "args": ["\${__dirname}/borea.mjs", "mcp"] }
  }
}
EOF
export TZ=UTC
chmod 644 manifest.json borea.mjs
touch -t 200001010000 manifest.json borea.mjs
zip -Xq bundle.zip manifest.json borea.mjs
mv bundle.zip "$output"
sha256sum "$output"
