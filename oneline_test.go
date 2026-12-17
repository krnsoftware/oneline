package main

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const originalID = "1234567890abcdef"
const deletedID = "fedcba0987654321"
const password = "legacy-user-password"
const mcpPassword = "separate-MCP-passphrase"
const shortcutToken = "existing-shortcut-token"
const clientSecret = "sample-client-secret"

func put(t *testing.T, path, data string) {
	t.Helper()
	if e := os.WriteFile(path, []byte(data), 0600); e != nil {
		t.Fatal(e)
	}
}
func fixture(t *testing.T) (*App, string, string) {
	t.Helper()
	temp := t.TempDir()
	doc := filepath.Join(temp, "public")
	root := filepath.Join(temp, "private")
	if e := os.Mkdir(doc, 0700); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"data", "edits", "private/sessions", "mcp"} {
		if e := os.MkdirAll(filepath.Join(root, p), 0700); e != nil {
			t.Fatal(e)
		}
	}
	put(t, filepath.Join(root, "data", "2026-11.txt"), "2026-11-01T09:10:11+09:00\t"+deletedID+"\t消えるメモ\n2026-11-03T21:14:15+09:00\t"+originalID+"\t以前の内容 https://example.org/a?b=1&c=2\n")
	put(t, filepath.Join(root, "edits", "edits.txt"), "2026-11-04T01:00:00+09:00\t"+originalID+"\tE\t現在の内容 <script>alert(1)</script> https://example.org/a?b=1&c=2\n2026-11-04T02:00:00+09:00\t"+deletedID+"\tD\t\n")
	salt := bytes.Repeat([]byte{0xa1}, 16)
	legacyHash := hex.EncodeToString(pbkdf2([]byte(password), salt, 100000, 32, sha1.New))
	put(t, filepath.Join(root, "private", "auth.conf"), fmt.Sprintf("username=owner\nalgorithm=pbkdf2-hmac-sha1\niterations=100000\nsalt=%x\npassword_hash=%s\nauth_id=legacy-id\n", salt, legacyHash))
	put(t, filepath.Join(root, "private", "shortcut.conf"), "algorithm=sha256\ntoken_hash="+digest(shortcutToken)+"\n")
	pp, e := makePassword("mcp", mcpPassword)
	if e != nil {
		t.Fatal(e)
	}
	put(t, filepath.Join(root, "mcp", "passphrase.conf"), string(pp))
	conf := filepath.Join(root, "oneline.json")
	put(t, conf, fmt.Sprintf(`{"base_url":"https://test.example/oneline/index.cgi","storage_dir":".","mcp":{"client_id":"test-client","client_secret_sha256":"%s","redirect_uri":"https://chatgpt.com/connector/oauth/example","allow_append":true,"allow_update":true}}`, digest(clientSecret)))
	cfg, e := loadConfig(conf, doc)
	if e != nil {
		t.Fatal(e)
	}
	return newApp(cfg), conf, doc
}
func TestPBKDF2(t *testing.T) {
	got := hex.EncodeToString(pbkdf2([]byte("password"), []byte("salt"), 2, 20, sha1.New))
	if got != "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957" {
		t.Fatal(got)
	}
}
func TestConfig(t *testing.T) {
	a, conf, doc := fixture(t)
	if _, e := loadConfig(conf, ""); e == nil {
		t.Fatal("missing docroot accepted")
	}
	insidePath := filepath.Join(doc, "cfg.json")
	b, _ := os.ReadFile(conf)
	put(t, insidePath, string(b))
	if _, e := loadConfig(insidePath, doc); e == nil {
		t.Fatal("public config accepted")
	}
	sym := filepath.Join(doc, "link")
	if e := os.Symlink(a.cfg.root, sym); e != nil {
		t.Fatal(e)
	}
	if _, e := loadConfig(filepath.Join(sym, "oneline.json"), doc); e == nil {
		t.Fatal("symlink config accepted")
	}
	p := filepath.Join(a.cfg.root, "private")
	if e := os.Chmod(p, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := loadConfig(conf, doc); e == nil {
		t.Fatal("public permissions accepted")
	}
}
func TestLegacyStore(t *testing.T) {
	a, _, _ := fixture(t)
	s := a.store
	originalFile := filepath.Join(s.root, "data", "2026-11.txt")
	original, _ := os.ReadFile(originalFile)
	m, e := s.list(Search{Limit: 10})
	if e != nil || len(m) != 1 || m[0].ID != originalID {
		t.Fatalf("%v %v", m, e)
	}
	for _, q := range []string{"2026/11/03 21:14", "現在 HTTPS", "現在,内容"} {
		ms, e := s.list(Search{Query: q, Limit: 10})
		if e != nil || len(ms) != 1 {
			t.Fatalf("query %s: %v %v", q, ms, e)
		}
	}
	ms, e := s.list(Search{Query: "以前", History: true, Limit: 10})
	if e != nil || len(ms) != 1 || !ms[0].HistoricalMatch {
		t.Fatal(ms, e)
	}
	ms, e = s.list(Search{Deleted: true, Limit: 10})
	if e != nil || len(ms) != 2 || !ms[1].Deleted {
		t.Fatal(ms, e)
	}
	if _, e = s.change(deletedID, "E", "wrong", ""); e == nil {
		t.Fatal("edited deleted memo")
	}
	m0, e := s.get(originalID)
	if e != nil {
		t.Fatal(e)
	}
	m1, e := s.change(originalID, "E", "edited", m0.Revision)
	if e != nil || m1.Body != "edited" {
		t.Fatal(m1, e)
	}
	if _, e = s.change(originalID, "E", "stale", m0.Revision); e != errConflict {
		t.Fatalf("stale %v", e)
	}
	if _, e = s.change(originalID, "D", "", ""); e != nil {
		t.Fatal(e)
	}
	v, e := s.change(originalID, "R", "", "")
	if e != nil || v.Body != "edited" || v.Deleted {
		t.Fatal(v, e)
	}
	b, _ := os.ReadFile(originalFile)
	if !bytes.Equal(b, original) {
		t.Fatal("original data modified")
	}
	n, e := s.append("一行\r\n二行\t三行")
	if e != nil || n.Body != "一行 二行 三行" {
		t.Fatal(n, e)
	}
}
func TestConcurrentAppend(t *testing.T) {
	a, _, _ := fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, e := a.store.append(fmt.Sprintf("concurrent-%d", i)); e != nil {
				t.Error(e)
			}
		}(i)
	}
	wg.Wait()
	m, e := a.store.list(Search{Query: "concurrent-", Limit: 100})
	if e != nil || len(m) != 24 {
		t.Fatal(len(m), e)
	}
	ids := map[string]bool{}
	for _, x := range m {
		if ids[x.ID] {
			t.Fatal("duplicate")
		}
		ids[x.ID] = true
	}
}
func request(a *App, method, path, ct, body string, cookies []*http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, a.cfg.origin+path, strings.NewReader(body))
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}
func formReq(a *App, path string, q url.Values, cookies []*http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	return request(a, "POST", path, "application/x-www-form-urlencoded", q.Encode(), cookies, headers)
}
func expect(t *testing.T, r *httptest.ResponseRecorder, status int, contains string) {
	t.Helper()
	if r.Code != status || contains != "" && !strings.Contains(r.Body.String(), contains) {
		t.Fatalf("status %d != %d or body missing %q: %.500s", r.Code, status, contains, r.Body.String())
	}
}
func TestBrowserAndShortcuts(t *testing.T) {
	a, _, _ := fixture(t)
	path := a.cfg.indexPath
	r := request(a, "GET", path, "", "", nil, nil)
	expect(t, r, 200, "oneline login")
	if strings.Contains(r.Body.String(), "現在の内容") {
		t.Fatal("unauthenticated text leak")
	}
	expect(t, request(a, "GET", path+"?partial=1", "", "", nil, nil), 401, "")
	// Legacy session file is accepted without re-login.
	oldToken := strings.Repeat("c", 64)
	put(t, a.auth.sessionPath(oldToken), fmt.Sprintf("%d\nlegacy-id\n", time.Now().Add(time.Hour).Unix()))
	oldCookies := []*http.Cookie{{Name: cookieName, Value: oldToken}}
	expect(t, request(a, "GET", path, "", "", oldCookies, nil), 200, "現在の内容")
	r = formReq(a, path, url.Values{"action": {"login"}, "username": {"owner"}, "password": {password}}, nil, nil)
	expect(t, r, 303, "")
	cookies := r.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("invalid session cookie")
	}
	token := csrf(cookies[0].Value)
	p := request(a, "GET", path, "", "", cookies, nil)
	expect(t, p, 200, "現在の内容")
	for _, want := range []string{"memo-normal", "memo-tools", "history-panel", "compose-form", "scroll-sentinel", "&lt;script&gt;", "noopener noreferrer", "input[name=csrf]", "style.css?v=0.1.1"} {
		if !strings.Contains(p.Body.String(), want) {
			t.Fatalf("missing UI marker %s", want)
		}
	}
	if strings.Contains(p.Body.String(), "<script>alert(1)</script>") {
		t.Fatal("XSS")
	}
	expect(t, formReq(a, path, url.Values{"action": {"add"}, "memo": {"blocked"}}, cookies, nil), 403, "CSRF")
	r = formReq(a, path, url.Values{"action": {"add_ajax"}, "memo": {"go版のメモ"}, "csrf": {token}}, cookies, nil)
	expect(t, r, 201, "go版のメモ")
	if r.Header().Get("X-Oneline-Count") != "1" {
		t.Fatal("wrong fragment count")
	}
	r = formReq(a, path, url.Values{"action": {"add_ajax"}, "memo": {"hidden"}, "q": {"unmatched search"}, "csrf": {token}}, cookies, nil)
	expect(t, r, 201, "")
	if r.Body.Len() != 0 {
		t.Fatal("nonmatching fragment")
	}
	expect(t, request(a, "GET", path+"?q=2026%2F11%2F03", "", "", cookies, nil), 200, "memo-search")
	m, e := a.store.get(originalID)
	if e != nil {
		t.Fatal(e)
	}
	r = formReq(a, path, url.Values{"action": {"edit"}, "id": {originalID}, "revision": {m.Revision}, "memo": {"編集した"}, "csrf": {token}}, cookies, nil)
	expect(t, r, 303, "")
	r = formReq(a, path, url.Values{"action": {"delete"}, "id": {originalID}, "csrf": {token}}, cookies, nil)
	expect(t, r, 303, "")
	if !strings.Contains(r.Header().Get("Location"), "deleted="+originalID) {
		t.Fatal("missing undo")
	}
	p = request(a, "GET", r.Header().Get("Location"), "", "", cookies, nil)
	expect(t, p, 200, "元に戻す")
	expect(t, formReq(a, path, url.Values{"action": {"restore"}, "id": {originalID}, "csrf": {token}}, cookies, nil), 303, "")
	expect(t, request(a, "GET", path+"?show_deleted=1&history=1", "", "", cookies, nil), 200, "削除済み")
	var b bytes.Buffer
	mp := multipart.NewWriter(&b)
	_ = mp.WriteField("memo", "iOSから投稿")
	_ = mp.Close()
	r = request(a, "POST", a.cfg.postPath, mp.FormDataContentType(), b.String(), nil, map[string]string{"X-Oneline-Token": shortcutToken})
	expect(t, r, 201, "OK\t")
	if len(strings.Split(strings.TrimSpace(r.Body.String()), "\t")) != 3 {
		t.Fatal("legacy response changed")
	}
	expect(t, request(a, "GET", path+"?q=iOS", "", "", cookies, nil), 200, "iOSから投稿")
	expect(t, formReq(a, path, url.Values{"action": {"logout"}, "csrf": {token}}, cookies, nil), 303, "")
	r = request(a, "GET", path, "", "", cookies, nil)
	expect(t, r, 200, "oneline login")
}
func rpc(a *App, method string, params any, token string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(object{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	headers := map[string]string{}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	return request(a, "POST", a.cfg.mcpPath, "application/json", string(b), nil, headers)
}
func result(t *testing.T, r *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	expect(t, r, 200, "")
	var v map[string]any
	if e := json.Unmarshal(r.Body.Bytes(), &v); e != nil {
		t.Fatal(e)
	}
	x, ok := v["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result %s", r.Body.String())
	}
	return x
}
func TestOAuthMCP(t *testing.T) {
	a, _, _ := fixture(t)
	o := a.oauth
	path := a.cfg.mcpPath
	expect(t, request(a, "GET", path, "", "", nil, nil), 401, "unauthorized")
	expect(t, request(a, "GET", path+"/resource-metadata", "", "", nil, nil), 200, o.endpoint())
	expect(t, rpc(a, "tools/list", object{}, ""), 200, "update")
	expect(t, rpc(a, "tools/call", object{"name": "append", "arguments": object{"memo": "blocked anonymous"}}, ""), 200, "mcp/www_authenticate")
	m, _ := a.store.list(Search{Query: "blocked anonymous", Limit: 10})
	if len(m) != 0 {
		t.Fatal("anonymous mutation")
	}
	verify := strings.Repeat("v", 43)
	get := url.Values{"response_type": {"code"}, "client_id": {"test-client"}, "redirect_uri": {a.cfg.MCP.RedirectURI}, "code_challenge": {pkce(verify)}, "code_challenge_method": {"S256"}, "state": {"example-state"}, "resource": {o.endpoint()}, "scope": {scope}}
	r := request(a, "GET", path+"/oauth/authorize?"+get.Encode(), "", "", nil, nil)
	expect(t, r, 200, "専用パスフレーズ")
	if !strings.Contains(r.Header().Get("Content-Security-Policy"), a.cfg.MCP.RedirectURI) {
		t.Fatal("callback not in form-action")
	}
	cookies := r.Result().Cookies()
	re := regexp.MustCompile(`name="flow" value="([^"]+)"`)
	match := re.FindStringSubmatch(r.Body.String())
	if len(match) != 2 {
		t.Fatal("missing flow")
	}
	authForm := url.Values{"flow": {match[1]}, "passphrase": {mcpPassword}}
	expect(t, formReq(a, path+"/oauth/authorize", authForm, nil, nil), 403, "invalid_request")
	r = formReq(a, path+"/oauth/authorize", authForm, cookies, map[string]string{"Origin": a.cfg.origin})
	expect(t, r, 303, "")
	expect(t, formReq(a, path+"/oauth/authorize", authForm, cookies, nil), 403, "invalid_request")
	red, _ := url.Parse(r.Header().Get("Location"))
	if red.Query().Get("state") != "example-state" || red.Query().Get("iss") != o.endpoint()+"/oauth" {
		t.Fatal(red)
	}
	code := red.Query().Get("code")
	if code == "" {
		t.Fatal("no code")
	}
	tokenForm := url.Values{"grant_type": {"authorization_code"}, "client_id": {"test-client"}, "client_secret": {clientSecret}, "redirect_uri": {a.cfg.MCP.RedirectURI}, "resource": {o.endpoint()}, "code": {code}, "code_verifier": {strings.Repeat("x", 43)}}
	expect(t, formReq(a, path+"/oauth/token", tokenForm, nil, nil), 400, "invalid_grant")
	tokenForm.Set("code_verifier", verify)
	r = formReq(a, path+"/oauth/token", tokenForm, nil, nil)
	expect(t, r, 200, "access_token")
	var tokens map[string]any
	_ = json.Unmarshal(r.Body.Bytes(), &tokens)
	access := tokens["access_token"].(string)
	refresh := tokens["refresh_token"].(string)
	expect(t, formReq(a, path+"/oauth/token", tokenForm, nil, nil), 400, "invalid_grant")
	expect(t, rpc(a, "tools/call", object{"name": "recent", "arguments": object{}}, access), 200, "現在の内容")
	expect(t, rpc(a, "tools/call", object{"name": "search", "arguments": object{"query": "消える"}}, access), 200, `"memos":[]`)
	ar := result(t, rpc(a, "tools/call", object{"name": "append", "arguments": object{"memo": "MCP追記"}}, access))
	if ar["isError"] != false {
		t.Fatal(ar)
	}
	saved := ar["structuredContent"].(map[string]any)["memo"].(map[string]any)
	args := object{"id": saved["id"], "revision": saved["revision"], "memo": "MCP修正"}
	expect(t, rpc(a, "tools/call", object{"name": "update", "arguments": args}, access), 200, "MCP修正")
	expect(t, rpc(a, "tools/call", object{"name": "update", "arguments": args}, access), 200, "memo changed")
	notify := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"append","arguments":{"memo":"notification write"}}}`
	expect(t, request(a, "POST", path, "application/json", notify, nil, map[string]string{"Authorization": "Bearer " + access}), 202, "")
	ms, _ := a.store.list(Search{Query: "notification write", Limit: 10})
	if len(ms) != 0 {
		t.Fatal("notification mutation")
	}
	// Modern protocol discovery with request metadata and matching routing headers.
	modernBody := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	expect(t, request(a, "POST", path, "application/json", modernBody, nil, map[string]string{"Mcp-Protocol-Version": modern, "Mcp-Method": "server/discover"}), 200, "resultType")
	// Rotation invalidates previous access immediately; replay of the old refresh revokes the family.
	rf := url.Values{"grant_type": {"refresh_token"}, "client_id": {"test-client"}, "client_secret": {clientSecret}, "resource": {o.endpoint()}, "refresh_token": {refresh}}
	r = formReq(a, path+"/oauth/token", rf, nil, nil)
	expect(t, r, 200, "access_token")
	_ = json.Unmarshal(r.Body.Bytes(), &tokens)
	newAccess := tokens["access_token"].(string)
	expect(t, rpc(a, "tools/list", object{}, access), 401, "unauthorized")
	expect(t, formReq(a, path+"/oauth/token", rf, nil, nil), 400, "invalid_grant")
	expect(t, rpc(a, "tools/list", object{}, newAccess), 401, "unauthorized")
}
func TestReadOnlyAndHost(t *testing.T) {
	a, _, _ := fixture(t)
	a.cfg.MCP.AllowAppend = false
	a.cfg.MCP.AllowUpdate = false
	r := rpc(a, "tools/list", object{}, "")
	expect(t, r, 200, "recent")
	if strings.Contains(r.Body.String(), `"name":"append"`) {
		t.Fatal("write tool published")
	}
	if _, e := a.oauth.invoke("append", json.RawMessage(`{"memo":"x"}`)); e == nil {
		t.Fatal("write allowed")
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://test.example"+a.cfg.indexPath, nil)
	a.ServeHTTP(w, req)
	expect(t, w, 403, "")
	req = httptest.NewRequest("GET", "https://other.example"+a.cfg.indexPath, nil)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, req)
	expect(t, w, 403, "")
}
