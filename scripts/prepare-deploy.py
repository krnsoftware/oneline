#!/usr/bin/env python3
"""Prepare a new oneline installation locally. Never connects to the host."""
import argparse
import getpass
import hashlib
import json
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]
PUBLIC_FILES = {"index.cgi": 0o755, "post.cgi": 0o755, "mcp.cgi": 0o755,
                "style.css": 0o644, "app.js": 0o644}

def https_url(value, script=False):
    u = urllib.parse.urlsplit(value)
    if (u.scheme != "https" or not u.hostname or u.netloc != u.netloc.lower()
        or u.username is not None or u.password is not None or u.query or u.fragment
        or not re.fullmatch(r"/[A-Za-z0-9._/-]+", u.path)
        or "//" in u.path or any(p in (".", "..") for p in u.path.split("/"))
        or urllib.parse.urlunsplit(u) != value):
        raise ValueError("Use the exact canonical HTTPS URL without query or fragment")
    if script and not u.path.endswith("/index.cgi"):
        raise ValueError("--url must end with /index.cgi")
    return u

def absolute_server_path(value):
    if (not re.fullmatch(r"/[A-Za-z0-9._/-]+", value) or value.endswith("/")
        or "//" in value or any(s in (".", "..") for s in value.split("/"))):
        raise ValueError("Use a normalized absolute server path, without a trailing slash")
    return value

def text(path, data, mode=0o600):
    path.write_text(data, encoding="utf-8")
    path.chmod(mode)

def copy_regular(src, dest, mode):
    if src.is_symlink() or not src.is_file():
        raise ValueError(f"Not a regular file: {src}")
    shutil.copyfile(src, dest)
    dest.chmod(mode)

def admin(config, command, *args, stdin=None):
    p = subprocess.run(["go", "run", command, "-config", str(config), *args],
                       cwd=ROOT, input=stdin, capture_output=True, check=False)
    if p.returncode:
        raise RuntimeError(f"{args[0]} failed: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout.decode()

def prompt_password(label):
    if not sys.stdin.isatty():
        raise ValueError(f"{label} requires an interactive terminal")
    first = getpass.getpass(label + ": ")
    second = getpass.getpass("Confirm: ")
    if first != second:
        raise ValueError("Passwords do not match")
    if len(first) < 15 or len(first.encode("utf-8")) > 1024 or any(c in first for c in "\r\n\x00"):
        raise ValueError("Password must contain 15 or more characters (max 1024 UTF-8 bytes)")
    return (first + "\n" + second + "\n").encode()

def migrate(legacy, private):
    for part in ("data", "edits", "private"):
        d = legacy / part
        if d.is_symlink() or not d.is_dir():
            raise ValueError(f"Legacy backup is missing a real directory: {d}")
    for file in sorted((legacy / "data").iterdir()):
        if re.fullmatch(r"\d{4}-\d{2}\.txt", file.name):
            copy_regular(file, private / "data" / file.name, 0o600)
        elif file.name.endswith(".txt"):
            raise ValueError(f"Unexpected memo filename; inspect before migration: {file.name}")
    for path in ("edits/edits.txt", "private/auth.conf", "private/shortcut.conf"):
        src = legacy / path
        if src.exists() or src.is_symlink():
            copy_regular(src, private / path, 0o600)

def verify_build(dist):
    if (dist / "VERSION").read_text().strip() != (ROOT / "VERSION").read_text().strip():
        raise ValueError("Build artifact version does not match this checkout")
    hashes = {}
    for line in (dist / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        name = name.lstrip("*")
        if name not in PUBLIC_FILES or name in hashes or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Invalid build checksum manifest")
        hashes[name] = digest
    if set(hashes) != set(PUBLIC_FILES):
        raise ValueError("Incomplete build checksum manifest")
    for name, digest in hashes.items():
        p = dist / "public" / name
        if p.is_symlink() or not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Build checksum mismatch: {name}")

def prepare(args):
    https_url(args.url, script=True)
    private_path = absolute_server_path(args.private_path)
    if args.public_path:
        absolute_server_path(args.public_path)
        # FTP paths may be relative to a chroot, so this is only an additional
        # precaution. CGI also checks the true filesystem DocumentRoot.
        if (private_path == args.public_path or private_path.startswith(args.public_path + "/")
                or args.public_path.startswith(private_path + "/")):
            raise ValueError("Private and public paths must not overlap")
    if args.mcp_callback:
        https_url(args.mcp_callback)
    elif args.allow_append:
        raise ValueError("--allow-append requires --mcp-callback")
    out = pathlib.Path(args.out).expanduser().resolve()
    # A private deployment package must never be staged inside a Git checkout.
    if out == ROOT or ROOT in out.parents or any((p / ".git").exists() for p in out.parents):
        raise ValueError("Choose an output directory outside Git repositories")
    if out.exists() or not out.parent.is_dir():
        raise ValueError("Output must not exist; its parent directory must exist")
    if args.legacy:
        legacy = pathlib.Path(args.legacy).expanduser().resolve(strict=True)
        if not legacy.is_dir() or legacy == out or legacy in out.parents:
            raise ValueError("Choose a separate local backup of the legacy installation")
    else:
        legacy = None
    with tempfile.TemporaryDirectory(prefix=".oneline-prepare-", dir=out.parent) as temp:
        work = pathlib.Path(temp)
        if args.artifact_dir:
            dist = pathlib.Path(args.artifact_dir).expanduser().resolve(strict=True)
        else:
            dist = work / "build"
            subprocess.run(["sh", str(ROOT / "scripts/build.sh"), str(dist)], cwd=ROOT, check=True)
        verify_build(dist)
        payload = work / "payload"
        payload.mkdir(mode=0o700)
        public = payload / "public"
        public.mkdir(mode=0o700)
        private = payload / "private"
        private.mkdir(mode=0o700)
        for name, mode in PUBLIC_FILES.items():
            copy_regular(dist / "public" / name, public / name, mode)
        config = private / "oneline.json"
        text(config, json.dumps({"base_url": args.url}, indent=2) + "\n")
        admin(config, "./cmd/oneline", "-init")
        if legacy:
            migrate(legacy, private)
        # Verify complete data before requesting or generating secrets.
        verified = admin(config, "./cmd/oneline", "-check-data").strip()
        if not (private / "private" / "auth.conf").exists() or args.reset_login:
            if not sys.stdin.isatty():
                raise ValueError("New browser credentials require an interactive terminal")
            user = input("Browser login name: ").strip()
            if not user:
                raise ValueError("Empty browser login name")
            admin(config, "./cmd/oneline", "-set-login", user, stdin=prompt_password("Browser password"))
        if not (private / "private" / "shortcut.conf").exists() or args.new_shortcut_token:
            raw = admin(config, "./cmd/oneline", "-new-shortcut-token").strip()
            if not re.fullmatch(r"[0-9a-f]{64}", raw):
                raise RuntimeError("Unexpected Shortcut token result")
            text(payload / "shortcut-token-LOCAL-ONLY.txt", raw + "\n")
        endpoint = args.url.rsplit("/", 1)[0] + "/mcp.cgi"
        if args.mcp_callback:
            secret = secrets.token_urlsafe(32)
            mcp = {"client_id": "oneline-chatgpt", "client_secret_sha256": hashlib.sha256(secret.encode()).hexdigest(),
                   "redirect_uri": args.mcp_callback, "allow_append": args.allow_append}
            text(private / "private" / "mcp.json", json.dumps(mcp, indent=2) + "\n")
            admin(config, "./cmd/oneline-mcp", "-set-passphrase", stdin=prompt_password("Separate MCP AI passphrase"))
            text(payload / "client-secret-LOCAL-ONLY.txt", secret + "\n")
        hta = 'DirectoryIndex index.cgi\nSetEnv ONELINE_CONFIG "'+private_path+'/oneline.json"\nSetEnvIf Authorization "^(.+)$" HTTP_AUTHORIZATION=$1\n'
        text(public / ".htaccess", hta, 0o644)
        mcp_path = urllib.parse.urlsplit(endpoint).path
        rule = re.escape(mcp_path.lstrip("/"))
        text(payload / "root-htaccess-add.txt",
             f"RewriteEngine On\nRewriteRule ^\\.well-known/oauth-authorization-server/{rule}/oauth$ {mcp_path}/authorization-metadata [L]\n"
             f"RewriteRule ^\\.well-known/oauth-protected-resource/{rule}$ {mcp_path}/resource-metadata [L]\n")
        text(payload / "DEPLOY-LOCAL.txt",
             f"Browser URL: {args.url}\nMCP URL: {endpoint}\nServer private path: {private_path}\n"
             f"Public upload directory: {args.public_path or '(choose the FTP directory corresponding to the browser URL)'}\n"
             f"Verified: {verified}\nMCP setup: {'configured' if args.mcp_callback else 'not configured; follow DEPLOY.md later'}\n\n"
             "Upload only public/ contents to the web directory; private/ contents ONLY to the non-web directory.\n"
             "The hosting provider's FTP paths may differ from actual filesystem paths. ONELINE_CONFIG uses the latter.\n"
             "Merge the generated .htaccess and root-htaccess-add.txt into existing settings; do not overwrite unrelated rules.\n"
             "Keep all *-LOCAL-ONLY.txt and this file local. Never upload to the web root or to Git.\n"
             "Ensure server private directories 700, files 600, CGI 755, CSS/JS/.htaccess 644.\n"
             "Create empty private directories as needed; do not upload old Ruby session files.\n"
             "No automatic server connection was performed. Test with a new URL before switching from the old installation.\n")
        copy_regular(ROOT / "docs/DEPLOY.md", payload / "DEPLOY.md", 0o600)
        # Do not overwrite an existing package; rename only after full local success.
        if out.exists():
            raise ValueError("Output path appeared while preparing")
        payload.rename(out)
    print(f"Prepared: {out}")
    print(verified)
    print("Read DEPLOY-LOCAL.txt; no server changes were made.")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="canonical HTTPS URL ending in /index.cgi")
    parser.add_argument("--private-path", required=True, help="absolute server filesystem path outside DocumentRoot")
    parser.add_argument("--public-path", help="optional FTP path of the public directory")
    parser.add_argument("--out", required=True, help="new local output directory, outside Git")
    parser.add_argument("--legacy", help="local backup containing legacy data/, edits/, private/")
    parser.add_argument("--artifact-dir", help="extracted successful Actions artifact; otherwise build locally")
    parser.add_argument("--reset-login", action="store_true", help="replace migrated browser credentials")
    parser.add_argument("--new-shortcut-token", action="store_true", help="replace migrated Shortcut token")
    parser.add_argument("--mcp-callback", help="exact ChatGPT OAuth callback URI; omit to set up later")
    parser.add_argument("--allow-append", action="store_true", help="explicitly allow MCP to append")
    try:
        prepare(parser.parse_args())
    except (ValueError, OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Preparation failed: {exc}\n")
if __name__ == "__main__":
    main()
