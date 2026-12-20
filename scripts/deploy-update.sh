#!/bin/sh
# Optional manual FTPS update of an already configured installation.
# Never uploads data, authentication files, or .htaccess.
set -eu
cd "$(dirname "$0")/.."
mode="${1:---dry-run}"
[ "$#" -le 1 ] || { echo "Usage: sh scripts/deploy-update.sh [--dry-run|--apply]" >&2; exit 2; }
files="style.css app.js index.cgi post.cgi mcp.cgi"
case "$mode" in
    --dry-run)
        printf '%s\n' "Manual deployment plan (no build or connection):" "dist/public/ -> ${ONELINE_PUBLIC_DIR:-<configure remote public directory>}"
        for f in $files; do printf '  %s\n' "$f"; done
        exit 0 ;;
    --apply) ;;
    *) echo "Usage: sh scripts/deploy-update.sh [--dry-run|--apply]" >&2; exit 2 ;;
esac
: "${ONELINE_FTPS_URL:?Set to ftp://hostname:21/ (TLS required)}"
: "${ONELINE_PUBLIC_DIR:?Set to absolute FTP path of existing public oneline directory}"
: "${ONELINE_NETRC:?Set to a local mode-600 netrc file}"
# Strictly restrict command/URL interpolations to ordinary hostname/path syntax.
printf '%s\n' "$ONELINE_FTPS_URL" | grep -Eq '^ftp://[A-Za-z0-9.-]+(:[0-9]+)?/$' || exit 2
printf '%s\n' "$ONELINE_PUBLIC_DIR" | grep -Eq '^/[A-Za-z0-9._/-]+$' || exit 2
case "$ONELINE_PUBLIC_DIR/" in
    *'/../'*|*'/./'*|*'//'*) echo "Use normalized non-root directory" >&2; exit 2 ;;
esac
[ -f "$ONELINE_NETRC" ] && [ ! -L "$ONELINE_NETRC" ] || exit 2
case "$(uname -s)" in
  Darwin) perm=$(stat -f '%Lp' "$ONELINE_NETRC");;
  *) perm=$(stat -c '%a' "$ONELINE_NETRC");;
esac
[ "$perm" = 600 ] || { echo "netrc permissions must be 600" >&2; exit 2; }
for f in $files; do [ -f "dist/public/$f" ] || { echo "Build/download dist first" >&2; exit 2; }; done
tag="oneline-$(date +%s)-$$"
ftps() {
    curl --disable --silent --show-error --fail --ssl-reqd --netrc-file "$ONELINE_NETRC" --noproxy '*' --connect-timeout 30 "$@"
}
# Stage every file before replacing live names.
for f in $files; do
    case "$f" in *.cgi) perm=755;; *) perm=644;; esac
    tmp="$ONELINE_PUBLIC_DIR/.$tag-$f.tmp"
    ftps --upload-file "dist/public/$f" --quote "-SITE CHMOD $perm $tmp" "$ONELINE_FTPS_URL$tmp"
done
set --
for f in $files; do
    set -- "$@" --quote "RNFR $ONELINE_PUBLIC_DIR/.$tag-$f.tmp" --quote "RNTO $ONELINE_PUBLIC_DIR/$f"
done
if ! ftps --head --output /dev/null "$@" "$ONELINE_FTPS_URL"; then
    echo "Activation may be partial. Check files and staged .$tag-*.tmp before retrying." >&2
    exit 1
fi
echo "Executable/assets updated. Verify live endpoints."
