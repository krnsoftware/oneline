#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 022
mkdir -p dist/public
GOOS="${GOOS:-linux}" GOARCH="${GOARCH:-amd64}" CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags='-s -w' -o dist/public/index.cgi .
cp dist/public/index.cgi dist/public/post.cgi
cp dist/public/index.cgi dist/public/mcp.cgi
cp style.css dist/public/style.css
chmod 755 dist/public/index.cgi dist/public/post.cgi dist/public/mcp.cgi
chmod 644 dist/public/style.css
printf 'Built dist/public/{index,post,mcp}.cgi and style.css\n'
