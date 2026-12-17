#!/usr/bin/env python3
"""Process-per-request integration check with synthetic legacy files; no real data."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.parse

def write(p, b):
    if isinstance(b, str):
        b = b.encode()
    p.write_bytes(b)
    p.chmod(0o600)

def execute(binary, conf, doc, path, method="GET", data=None, headers=None,
            script="/oneline/index.cgi", path_info="", https=True, config=True):
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("HTTP_"):
            env.pop(k)
    u = urllib.parse.urlsplit(path)
    env.update({
        "GATEWAY_INTERFACE": "CGI/1.1",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "SERVER_NAME": "example.com",
        "HTTP_HOST": "example.com",
        "REQUEST_METHOD": method,
        "REQUEST_URI": path,
        "SCRIPT_NAME": script,
        "PATH_INFO": path_info,
        "QUERY_STRING": u.query,
        "DOCUMENT_ROOT": str(doc),
        "HTTPS": "on" if https else "off",
        "REMOTE_ADDR": "127.0.0.1",
        "ONELINE_CONFIG": str(conf) if config else "",
    })
    raw = b""
    if isinstance(data, dict) and 'jsonrpc' not in data:
        raw = urllib.parse.urlencode(data).encode()
        env["CONTENT_TYPE"] = "application/x-www-form-urlencoded"
    elif data is not None:
        raw = json.dumps(data).encode()
        env["CONTENT_TYPE"] = "application/json"
    env["CONTENT_LENGTH"] = str(len(raw))
    env.update(headers or {})
    p = subprocess.run([str(binary)], input=raw, env=env, capture_output=True, check=True, timeout=15)
    head, body = p.stdout.split(b"\r\n\r\n", 1) if b"\r\n\r\n" in p.stdout else p.stdout.split(b"\n\n", 1)
    h = {}
    for line in head.decode().splitlines():
        k, v = line.split(":", 1)
        h[k.lower()] = v.strip()
    return int(h.get("status", "200").split()[0]), h, body.decode()

def main(binary):
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        public = t / "public"
        old = public / "oneline"
        for d in ("data", "edits", "private/sessions"):
            (old / d).mkdir(parents=True, mode=0o700)
        memo = "2026-11-03T21:14:15+09:00\t1234567890abcdef\t旧版のメモ\n"
        write(old / "data/2026-11.txt", memo)
        salt = "ab" * 16
        password = "fixture-password"
        pw = hashlib.pbkdf2_hmac("sha1", password.encode(), bytes.fromhex(salt), 100000, 32).hex()
        write(old / "private/auth.conf",
              f"username=owner\nalgorithm=pbkdf2-hmac-sha1\niterations=100000\nsalt={salt}\npassword_hash={pw}\nauth_id=legacy-auth\n")
        token = "fixture-shortcut"
        write(old / "private/shortcut.conf", f"token_hash={hashlib.sha256(token.encode()).hexdigest()}\n")
        private = t / "private"
        migration = Path(__file__).with_name("migrate.py")
        subprocess.run(["python3", str(migration), "--source", str(old), "--target", str(private),
                        "--document-root", str(public)], check=True)
        assert (private / "data/2026-11.txt").read_bytes() == (old / "data/2026-11.txt").read_bytes()
        # Must reject overwrites and public destination.
        for dest in (private, public / "bad"):
            p = subprocess.run(["python3", str(migration), "--source", str(old), "--target", str(dest),
                                "--document-root", str(public)], capture_output=True)
            assert p.returncode != 0
        conf = private / "oneline.json"
        write(conf, json.dumps({"base_url": "https://example.com/oneline/index.cgi", "storage_dir": ".",
                              "mcp": {"client_id": "fixture-client", "client_secret_sha256": "a" * 64,
                                      "redirect_uri": "https://chatgpt.com/connector/oauth/fixture",
                                      "allow_append": True, "allow_update": True}}))
        index = "/oneline/index.cgi"
        post = "/oneline/post.cgi"
        mcp = "/oneline/mcp.cgi"
        assert execute(binary, conf, public, index, config=False)[0] == 503
        assert execute(binary, conf, public, index, https=False)[0] == 403
        s, h, b = execute(binary, conf, public, index)
        assert s == 200 and "oneline login" in b and "旧版のメモ" not in b
        s, h, b = execute(binary, conf, public, index, "POST", {"action": "login", "username": "owner", "password": password})
        assert s == 303, (s, b)
        cookie = h["set-cookie"].split(";", 1)[0]
        s, h, b = execute(binary, conf, public, index, headers={"HTTP_COOKIE": cookie})
        assert s == 200 and "旧版のメモ" in b
        csrf = re.search(r'name="csrf" value="([a-f0-9]+)"', b)[1]
        s, h, b = execute(binary, conf, public, index, "POST", {"action": "add_ajax", "memo": "新しいメモ", "csrf": csrf}, {"HTTP_COOKIE": cookie})
        assert s == 201 and "新しいメモ" in b
        s, h, b = execute(binary, conf, public, post, "POST", {"memo": "shortcut"}, {"HTTP_X_ONELINE_TOKEN": token}, script=post)
        assert s == 201 and b.startswith("OK\t")
        # Existing public data was not touched. All writes were in new private tree.
        assert (old / "data/2026-11.txt").read_text() == memo
        assert len(list((old / "data").glob("*.txt"))) == 1
        s, h, b = execute(binary, conf, public, mcp, script=mcp)
        assert s == 401 and "resource_metadata=" in h["www-authenticate"]
        s, h, b = execute(binary, conf, public, mcp, "POST", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, script=mcp)
        assert s == 200 and '"name":"append"' in b and "旧版のメモ" not in b
        s, h, b = execute(binary, conf, public, "/.well-known/oauth-authorization-server" + mcp + "/oauth",
                          script=mcp, path_info="/authorization-metadata")
        assert s == 200 and json.loads(b)["issuer"] == "https://example.com" + mcp + "/oauth"
        s, h, b = execute(binary, conf, public, "/.well-known/oauth-protected-resource" + mcp,
                          script=mcp, path_info="/resource-metadata")
        assert s == 200 and json.loads(b)["resource"] == "https://example.com" + mcp
        print("CGI migration, legacy login, browser storage, Shortcut and MCP discovery: PASS")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    main(args.binary.resolve(strict=True))
