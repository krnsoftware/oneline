"""Real CGI-process integration test. Uses only generated test data."""
import base64
import email.parser
import hashlib
import html
import json
import os
import pathlib
import re
import subprocess
import tempfile
import urllib.parse
import sys

binaries = pathlib.Path(sys.argv[1]).resolve()
origin = "https://example.test"
index = origin + "/oneline/index.cgi"
post_endpoint = origin + "/oneline/post.cgi"
mcp = origin + "/oneline/mcp.cgi"
callback = "https://client.example.test/callback"
password = "test password only 0123456789"
ai_pass = "AI test password only 987654321"
client = "oneline-test"
secret = "example-client-secret-only-no-production"
old_token = "a" * 64
old_id = "a7c31d9e842fb610"

def write(p, data):
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    p.chmod(0o600)

def admin(binary, *args, stdin=None):
    p = subprocess.run([str(binaries / binary), "-config", str(config), *args],
                       input=stdin, capture_output=True, check=True, timeout=30)
    return p.stdout.decode()

def call(url, method="GET", body=None, headers=None, expected=200, tls=True, root=None, config_path=None):
    u = urllib.parse.urlsplit(url)
    script = "mcp.cgi" if "mcp.cgi" in u.path else ("post.cgi" if u.path.endswith("/post.cgi") else "index.cgi")
    env = {k:v for k,v in os.environ.items() if not k.startswith("HTTP_") and k not in
           ("HTTPS","GATEWAY_INTERFACE","REQUEST_URI","CONTENT_LENGTH","CONTENT_TYPE")}
    env.update(GATEWAY_INTERFACE="CGI/1.1", SERVER_PROTOCOL="HTTP/1.1",
               REQUEST_METHOD=method, HTTP_HOST=u.netloc, REQUEST_URI=u.path+("?" + u.query if u.query else ""),
               SCRIPT_NAME="/oneline/"+script, QUERY_STRING=u.query,
               DOCUMENT_ROOT=str(root or public), SCRIPT_FILENAME=str(public / script),
               ONELINE_CONFIG=str(config_path if config_path is not None else config))
    if tls: env["HTTPS"] = "on"
    if body is not None:
        if isinstance(body, str): body = body.encode()
        env.update(CONTENT_LENGTH=str(len(body)), CONTENT_TYPE="application/x-www-form-urlencoded")
    for k,v in (headers or {}).items():
        if k.lower()=="content-type": env["CONTENT_TYPE"]=v
        else: env["HTTP_"+k.upper().replace("-","_")]=v
    p = subprocess.run([str(binaries / script)], input=body or b"", capture_output=True, timeout=30, check=True, env=env)
    hdr, sep, raw = p.stdout.partition(b"\r\n\r\n")
    if not sep: hdr, sep, raw = p.stdout.partition(b"\n\n")
    assert sep, (url, p.stdout[:250], p.stderr[:250])
    h = email.parser.BytesHeaderParser().parsebytes(hdr + b"\n\n")
    status = int(h.get("Status", "200").split()[0])
    assert status == expected, (url, method, status, expected, raw[:250], p.stderr[:250])
    return h, raw.decode("utf-8")
def form(v): return urllib.parse.urlencode(v)
def rpc(method, params=None, token=None, modern=False):
    p=params or {}
    hdr={"Content-Type":"application/json"}
    if token: hdr["Authorization"]="Bearer "+token
    if modern:
        p={**p, "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}
        hdr.update({"Mcp-Protocol-Version":"2026-07-28","Mcp-Method":method})
        if method=="tools/call": hdr["Mcp-Name"]=p["name"]
    _,b=call(mcp,"POST",json.dumps({"jsonrpc":"2.0","id":1,"method":method,"params":p}),hdr)
    return json.loads(b)["result"]
def tool(name,args,access=None,modern=False): return rpc("tools/call",{"name":name,"arguments":args},access,modern)

with tempfile.TemporaryDirectory() as temp:
    base=pathlib.Path(temp)
    public=base/"www"; public.mkdir()
    private=base/"private";private.mkdir(0o700)
    config=private/"oneline.json"
    write(config,json.dumps({"base_url":index}))
    admin("index.cgi","-init")
    # v0.1.1 authentication/data copied byte-for-byte.
    salt=bytes(range(16))
    hashed=hashlib.pbkdf2_hmac("sha1",password.encode(),salt,100000,32).hex()
    write(private/"private"/"auth.conf",f"username=test\nalgorithm=pbkdf2-hmac-sha1\niterations=100000\nsalt={salt.hex()}\npassword_hash={hashed}\nauth_id={'b'*32}\n")
    original=f"2026-11-01T01:42:15+09:00\t{old_id}\tlegacy alpha <script>alert(1)</script>\n"
    source=private/"data"/"2026-11.txt";write(source,original)
    write(private/"edits"/"edits.txt",f"2026-11-02T01:42:15+09:00\t{old_id}\tE\tlegacy beta https://example.test/path\n")
    write(private/"private"/"shortcut.conf",f"algorithm=sha256\ntoken_hash={hashlib.sha256(old_token.encode()).hexdigest()}\n")
    assert "1 memo records" in admin("index.cgi","-check-data")
    # Unconfigured or public-root-overlapping instance fails closed.
    call(index,expected=503,root=base)
    call(index,expected=503,config_path="")
    call(index,expected=403,tls=False)
    _,body=call(index);assert "oneline login" in body and "legacy beta" not in body
    _,body=call(index+"?partial=1",expected=401);assert "legacy" not in body
    call(index,"POST",form({"action":"login","username":"test","password":password}),{"Origin":"https://wrong.test"},403)
    hdr,_=call(index,"POST",form({"action":"login","username":"test","password":password}),{"Origin":origin},303)
    cookie=hdr["Set-Cookie"].split(";",1)[0]
    web_headers={"Cookie":cookie,"Origin":origin}
    _,body=call(index,headers=web_headers)
    assert "legacy beta" in body and "&lt;script&gt;alert(1)&lt;/script&gt;" in body and '<script>alert(1)</script>' not in body
    assert body.count('id="memo-input"')==1 and 'id="search-q"' not in body
    assert 'id="compose-form" method="post"' in body
    csrf=html.unescape(re.search(r'name="csrf" value="([^"]+)"',body).group(1))
    _, search_body=call(index+"?q=legacy",headers=web_headers)
    assert search_body.count('id="memo-input"')==1 and 'placeholder="Search (AND)"' in search_body
    assert 'id="compose-form" method="get"' in search_body
    assert 'name="csrf" value="'+csrf+'" disabled' in search_body
    _, search_body=call(index+"?find=1",headers=web_headers)
    assert 'id="compose-form" method="get"' in search_body
    call(index,"POST",form({"action":"edit_ajax","csrf":csrf,"id":old_id,"memo":"anonymous"}),{"Origin":origin},401)
    call(index,"POST",form({"action":"add_ajax","memo":"blocked"}),web_headers,403)
    def change(action,**args): return call(index,"POST",form({"action":action,"csrf":csrf,**args}),web_headers,303)
    hdr,body=call(index,"POST",form({"action":"add_ajax","csrf":csrf,"memo":"new\r\nline\ttest"}),web_headers,201)
    assert hdr["X-Oneline-Count"]=="1" and "new line test" in body
    memo_id=re.search(r'data-memo-id="([a-f0-9]{16})"',body).group(1)
    change("edit",id=memo_id,memo="revised")
    hdr,edit_body=call(index,"POST",form({"action":"edit_ajax","csrf":csrf,"id":memo_id,"memo":"revised again","return_q":"revised"}),web_headers,200)
    assert hdr["X-Oneline-Count"]=="1" and 'data-memo-id="'+memo_id+'"' in edit_body and "revised again" in edit_body
    hdr,edit_body=call(index,"POST",form({"action":"edit_ajax","csrf":csrf,"id":memo_id,"memo":"changed","return_q":"revised"}),web_headers,200)
    assert hdr["X-Oneline-Count"]=="0" and not edit_body
    change("edit",id=memo_id,memo="revised")
    change("delete",id=memo_id)
    _,body=call(index+"?q=revised",headers=web_headers);assert "revised</span>" not in body
    change("restore",id=memo_id)
    _,body=call(index+"?q=revised",headers=web_headers);assert "revised</span>" in body
    _,body=call(index+"?q=alpha&history=1",headers=web_headers);assert old_id in body
    hdr,body=call(index+"?partial=1&offset=1",headers=web_headers);assert int(hdr["X-Oneline-Count"])>=1
    call(post_endpoint,"POST",form({"memo":"bad"}),{"X-Oneline-Token":"f"*64},403)
    _,body=call(post_endpoint,"POST",form({"memo":"shortcut memo"}),{"X-Oneline-Token":old_token},201)
    assert body.startswith("OK\t")
    boundary="oneline-test-boundary"
    multipart=f'--{boundary}\r\nContent-Disposition: form-data; name="memo"\r\n\r\n日本語 multipart\r\n--{boundary}--\r\n'
    _,body=call(post_endpoint,"POST",multipart,{"X-Oneline-Token":old_token,"Content-Type":"multipart/form-data; boundary="+boundary},201)
    assert body.startswith("OK\t")
    assert source.read_text()==original
    # MCP setup and full PKCE authorization-code flow.
    write(private/"private"/"mcp.json",json.dumps({"client_id":client,"client_secret_sha256":hashlib.sha256(secret.encode()).hexdigest(),"redirect_uri":callback,"allow_append":True}))
    admin("mcp.cgi","-set-passphrase",stdin=f"{ai_pass}\n{ai_pass}\n".encode())
    hdr,_=call(mcp,expected=401);assert "resource_metadata" in hdr["WWW-Authenticate"]
    _,b=call(mcp+"/resource-metadata");assert json.loads(b)["resource"]==mcp
    _,b=call(origin+"/.well-known/oauth-authorization-server/oneline/mcp.cgi/oauth");assert json.loads(b)["issuer"]==mcp+"/oauth"
    names=lambda reply: {t["name"] for t in reply["tools"]}
    assert names(rpc("tools/list"))=={"search","fetch","append"}
    assert rpc("server/discover",modern=True)["supportedVersions"][0]=="2026-07-28"
    res=tool("fetch",{"id":old_id});assert res["isError"] and "structuredContent" not in res
    res=tool("append",{"memo":"forbidden anonymous"});assert res["isError"]
    verifier="z"*64
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    hdr,b=call(mcp+"/authorize?"+form({"client_id":client,"redirect_uri":callback,"response_type":"code","resource":mcp,"code_challenge_method":"S256","code_challenge":challenge,"state":"test-state","scope":"oneline:access"}))
    flow=html.unescape(re.search(r'name="flow" value="([^"]+)"',b).group(1))
    oauth_cookie=hdr["Set-Cookie"].split(";",1)[0]
    hdr,_=call(mcp+"/authorize","POST",form({"decision":"allow","flow":flow,"passphrase":ai_pass}),{"Origin":origin,"Cookie":oauth_cookie},303)
    code=urllib.parse.parse_qs(urllib.parse.urlsplit(hdr["Location"]).query)["code"][0]
    credentials={"client_id":client,"client_secret":secret,"resource":mcp}
    exchange={**credentials,"grant_type":"authorization_code","redirect_uri":callback,"code":code,"code_verifier":verifier}
    call(mcp+"/token","POST",form({**exchange,"code_verifier":"x"*64}),expected=400)
    _,b=call(mcp+"/token","POST",form(exchange));tokens=json.loads(b)
    access=tokens["access_token"];refresh=tokens["refresh_token"]
    call(mcp+"/token","POST",form(exchange),expected=400)
    assert tool("fetch",{"id":old_id},access)["structuredContent"]["text"].startswith("legacy beta")
    assert old_id in {x["id"] for x in tool("search",{"query":"legacy"},access,True)["structuredContent"]["results"]}
    result=tool("append",{"memo":"MCP memo"},access)["structuredContent"];assert "id" in result
    change("delete",id=result["id"])
    assert tool("fetch",{"id":result["id"]},access)["isError"]
    _,b=call(mcp+"/token","POST",form({**credentials,"grant_type":"refresh_token","refresh_token":refresh}))
    new=json.loads(b)
    call(mcp+"/token","POST",form({**credentials,"grant_type":"refresh_token","refresh_token":refresh}),expected=400)
    call(mcp,"POST",json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/list"}),{"Content-Type":"application/json","Authorization":"Bearer "+new["access_token"]},401)
    write(private/"private"/"mcp.json",json.dumps({"client_id":client,"client_secret_sha256":hashlib.sha256(secret.encode()).hexdigest(),"redirect_uri":callback,"allow_append":False}))
    assert names(rpc("tools/list"))=={"search","fetch"}
    assert "forbidden anonymous" not in "".join(p.read_text() for p in (private/"data").glob("*.txt"))
    # Initial install package: reuse the tested artifact and copy a legacy
    # backup without ever transferring or including existing sessions/grants.
    prepared=base/"install"
    p=subprocess.run([sys.executable,str(pathlib.Path(__file__).with_name("prepare-deploy.py")),
                      "--url",index,"--private-path","/private/oneline",
                      "--public-path","/web/oneline","--out",str(prepared),
                      "--legacy",str(private),"--artifact-dir",str(binaries.parent)],
                     check=True,capture_output=True,text=True,timeout=120)
    assert "no server changes" in p.stdout
    assert set(p.name for p in (prepared/"public").iterdir())=={"index.cgi","post.cgi","mcp.cgi","style.css","app.js",".htaccess"}
    assert (prepared/"private"/"data"/"2026-11.txt").read_text()==original
    for rel in ("edits/edits.txt", "private/auth.conf", "private/shortcut.conf"):
        assert (prepared/"private"/rel).read_bytes()==(private/rel).read_bytes()
    for f in (private/"data").glob("*.txt"):
        assert (prepared/"private"/"data"/f.name).read_bytes()==f.read_bytes()
    assert prepared.stat().st_mode & 0o777 == 0o700
    assert (prepared/"private"/"oneline.json").stat().st_mode & 0o777 == 0o600
    assert (prepared/"public"/"index.cgi").stat().st_mode & 0o777 == 0o755
    assert not list((prepared/"private"/"private"/"sessions").iterdir())
    assert not (prepared/"private"/"private"/"mcp.json").exists()
    assert not list(prepared.glob("*-LOCAL-ONLY.txt"))
    assert not (prepared/"private"/"private"/"mcp").exists()
    assert 'SetEnv ONELINE_CONFIG "/private/oneline/oneline.json"' in (prepared/"public"/".htaccess").read_text()
    assert "RewriteRule ^\\.well-known/oauth-protected-resource/oneline/mcp\\.cgi$" in (prepared/"root-htaccess-add.txt").read_text()
    print("Install preparation: preserved data/auth/Shortcut, excluded sessions, separated public/private")
    print("CGI integration: browser, legacy data/auth, Shortcut, OAuth/PKCE, MCP read/append, revocation and permission separation passed")
