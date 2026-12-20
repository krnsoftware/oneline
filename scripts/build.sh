#!/bin/sh
# Run from any working directory. No network deployment.
set -eu
cd "$(dirname "$0")/.."
out="${1:-dist}"
mkdir -p "$out/public" "$out/config-examples"
export GOTOOLCHAIN=go1.23.12 GOOS=linux GOARCH=amd64 CGO_ENABLED=0
go build -trimpath -buildvcs=false -o "$out/public/index.cgi" ./cmd/oneline
go build -trimpath -buildvcs=false -o "$out/public/post.cgi" ./cmd/oneline-post
go build -trimpath -buildvcs=false -o "$out/public/mcp.cgi" ./cmd/oneline-mcp
cp style.css app.js "$out/public/"
chmod 755 "$out/public/"*.cgi
chmod 644 "$out/public/style.css" "$out/public/app.js"
cp oneline.json.example mcp.json.example public.htaccess.example root.htaccess.example "$out/config-examples/"
cp README.md VERSION LICENSE "$out/"
cp docs/DEPLOY.md "$out/DEPLOY.md"
(
    cd "$out/public"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum index.cgi post.cgi mcp.cgi style.css app.js > ../SHA256SUMS
    else
        shasum -a 256 index.cgi post.cgi mcp.cgi style.css app.js > ../SHA256SUMS
    fi
)
printf 'Built %s/public (Linux amd64). No server files changed.\n' "$out"
