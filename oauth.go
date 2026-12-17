package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const scope = "oneline:access"
const codeAge = 120
const accessAge = 3600
const grantAge = 90 * 86400
const flowAge = 600

var challengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var verifierRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var errGrant = errors.New("invalid grant")
var errFlow = errors.New("invalid authorization flow")

type flow struct {
	CookieHash, Challenge, State string
	Expires                      int64
}
type grant struct {
	Binding, FlowHash, Challenge, CodeHash, AccessHash, RefreshHash, PreviousRefreshHash string
	Expires, CodeExpires, AccessExpires                                                  int64
}
type oauthState struct {
	Grants []grant
}
type OAuth struct {
	cfg   *Config
	store Store
}

func oauthToken() (string, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func pkce(v string) string {
	b := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func (o *OAuth) endpoint() string                 { return o.cfg.origin + o.cfg.mcpPath }
func (o *OAuth) dir() string                      { return filepath.Join(o.cfg.root, "mcp") }
func (o *OAuth) passPath() string                 { return filepath.Join(o.dir(), "passphrase.conf") }
func (o *OAuth) pass() (map[string]string, error) { return readKV(o.passPath()) }
func (o *OAuth) binding() (string, error) {
	m, e := o.pass()
	if e != nil || m["auth_id"] == "" || m["password_hash"] == "" {
		return "", errors.New("MCP passphrase not configured")
	}
	b, e := json.Marshal(o.cfg.MCP)
	if e != nil {
		return "", e
	}
	return digest(o.endpoint() + "\n" + string(b) + "\n" + m["auth_id"]), nil
}
func (o *OAuth) transaction(binding string, fn func(*oauthState) error) error {
	return lock(filepath.Join(o.dir(), "oauth.lock"), true, func() error {
		current, e := o.binding()
		if e != nil || current != binding {
			return errGrant
		}
		p := filepath.Join(o.dir(), "state.json")
		var s oauthState
		b, e := privateRead(p, 512<<10)
		if e == nil {
			if e = json.Unmarshal(b, &s); e != nil {
				return e
			}
		} else if !os.IsNotExist(e) {
			return e
		}
		now := time.Now().Unix()
		grants := s.Grants[:0]
		for _, g := range s.Grants {
			if g.Expires > now && g.Binding == binding && (g.CodeHash == "" || g.CodeExpires > now) {
				grants = append(grants, g)
			}
		}
		s.Grants = grants
		if e = fn(&s); e != nil {
			return e
		}
		raw, e := json.Marshal(&s)
		if e != nil {
			return e
		}
		return writeAtomic(p, raw)
	})
}
func jsonReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func oauthError(w http.ResponseWriter, status int, e string) {
	jsonReply(w, status, map[string]any{"error": e})
}
func (o *OAuth) challenge() string {
	return `Bearer resource_metadata="` + o.endpoint() + `/resource-metadata"`
}
func (o *OAuth) unauthorized(w http.ResponseWriter, invalid bool) {
	ch := o.challenge()
	if invalid {
		ch += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", ch)
	oauthError(w, 401, "unauthorized")
}
func (o *OAuth) resourceMetadata() map[string]any {
	return map[string]any{
		"resource": o.endpoint(), "authorization_servers": []string{o.endpoint() + "/oauth"},
		"scopes_supported": []string{scope}, "bearer_methods_supported": []string{"header"},
	}
}
func (o *OAuth) authorizationMetadata() map[string]any {
	root := o.endpoint() + "/oauth"
	return map[string]any{
		"issuer": root, "authorization_endpoint": root + "/authorize", "token_endpoint": root + "/token", "revocation_endpoint": root + "/revoke",
		"response_types_supported": []string{"code"}, "response_modes_supported": []string{"query"}, "authorization_response_iss_parameter_supported": true, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":      []string{"client_secret_basic", "client_secret_post"},
		"revocation_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":           []string{"S256"}, "scopes_supported": []string{scope},
	}
}
func (o *OAuth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Values("Origin"); len(origin) > 0 && (len(origin) != 1 || origin[0] != o.cfg.origin) {
		http.Error(w, "forbidden origin", 403)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, o.cfg.mcpPath)
	switch path {
	case "/resource-metadata", "/authorization-metadata":
		if r.Method != "GET" || r.URL.RawQuery != "" {
			http.Error(w, "method or query not allowed", 405)
			return
		}
		if path == "/resource-metadata" {
			jsonReply(w, 200, o.resourceMetadata())
		} else {
			jsonReply(w, 200, o.authorizationMetadata())
		}
		return
	case "/oauth/authorize":
		o.authorize(w, r)
		return
	case "/oauth/token":
		o.token(w, r)
		return
	case "/oauth/revoke":
		o.revoke(w, r)
		return
	case "": // protocol
	default:
		http.NotFound(w, r)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", 400)
		return
	}
	authValues := r.Header.Values("Authorization")
	if len(authValues) > 1 {
		o.unauthorized(w, true)
		return
	}
	auth := r.Header.Get("Authorization")
	valid := false
	if auth != "" {
		if !strings.HasPrefix(strings.ToLower(auth), "bearer ") || !tokenRE.MatchString(auth[7:]) {
			o.unauthorized(w, true)
			return
		}
		var e error
		valid, e = o.access(auth[7:])
		if e != nil {
			http.Error(w, "MCP unavailable", 503)
			return
		}
		if !valid {
			o.unauthorized(w, true)
			return
		}
	}
	if r.Method != "POST" {
		if !valid {
			o.unauthorized(w, false)
		} else {
			w.Header().Set("Allow", "POST")
			http.Error(w, "POST only", 405)
		}
		return
	}
	o.serveMCP(w, r, valid)
}
func single(q url.Values, k string) bool      { return len(q[k]) == 1 }
func optional(q url.Values, k, v string) bool { return len(q[k]) == 0 || single(q, k) && q.Get(k) == v }
func (o *OAuth) validateAuthorization(q url.Values) bool {
	for _, k := range []string{"response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state"} {
		if !single(q, k) {
			return false
		}
	}
	return q.Get("response_type") == "code" && q.Get("client_id") == o.cfg.MCP.ClientID && q.Get("redirect_uri") == o.cfg.MCP.RedirectURI && q.Get("code_challenge_method") == "S256" && challengeRE.MatchString(q.Get("code_challenge")) && q.Get("state") != "" && len(q.Get("state")) <= 2048 && single(q, "resource") && q.Get("resource") == o.endpoint() && (len(q["scope"]) == 0 || single(q, "scope") && (q.Get("scope") == "" || q.Get("scope") == scope)) && optional(q, "response_mode", "query")
}

const flowCookie = "oneline_mcp_flow"

func (o *OAuth) cookie(w http.ResponseWriter, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: value, Path: o.cfg.mcpPath + "/oauth", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

var authTemplate = template.Must(template.New("consent").Parse(`<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>oneline MCP</title></head><body>
<h1>oneline MCP</h1><p>メモの検索・閲覧{{if .Append}}・追記{{end}}{{if .Update}}・修正{{end}}を許可しますか。</p>
{{if .Error}}<p>{{.Error}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="flow" value="{{.Flow}}"><label>専用パスフレーズ <input name="passphrase" type="password" autocomplete="current-password" required autofocus></label> <button type="submit">許可</button><button type="submit" name="deny" value="1" formnovalidate>拒否</button></form></body></html>`))

func (o *OAuth) consent(w http.ResponseWriter, raw, errText string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self' "+o.cfg.MCP.RedirectURI+"; base-uri 'none'; frame-ancestors 'none'")
	_ = authTemplate.Execute(w, map[string]any{"Flow": raw, "Action": o.cfg.mcpPath + "/oauth/authorize", "Error": errText, "Append": o.cfg.MCP.AllowAppend, "Update": o.cfg.MCP.AllowUpdate})
}

// Signed, short-lived consent form: anonymous discovery creates no files.
// The cookie and signature prevent modification or cross-browser reuse.
func packFlow(f flow, binding string) (string, error) {
	b, e := json.Marshal(f)
	if e != nil {
		return "", e
	}
	v := base64.RawURLEncoding.EncodeToString(b)
	h := hmac.New(sha256.New, []byte(binding))
	h.Write([]byte("consent-v1:" + v))
	return v + "." + base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}
func unpackFlow(raw, cookie, binding string) (flow, bool) {
	var f flow
	if len(raw) > 8192 || !tokenRE.MatchString(cookie) {
		return f, false
	}
	p := strings.Split(raw, ".")
	if len(p) != 2 {
		return f, false
	}
	h := hmac.New(sha256.New, []byte(binding))
	h.Write([]byte("consent-v1:" + p[0]))
	if !eq(p[1], base64.RawURLEncoding.EncodeToString(h.Sum(nil))) {
		return f, false
	}
	b, e := base64.RawURLEncoding.DecodeString(p[0])
	if e != nil || json.Unmarshal(b, &f) != nil {
		return f, false
	}
	now := time.Now().Unix()
	return f, eq(f.CookieHash, digest(cookie)) && f.Expires > now && f.Expires <= now+flowAge && challengeRE.MatchString(f.Challenge)
}
func (o *OAuth) authorize(w http.ResponseWriter, r *http.Request) {
	binding, e := o.binding()
	if e != nil {
		http.Error(w, "MCP authorization unavailable", 503)
		return
	}
	switch r.Method {
	case "GET":
		if len(r.URL.RawQuery) > 16384 {
			http.Error(w, "request too large", 413)
			return
		}
		q, e := url.ParseQuery(r.URL.RawQuery)
		if e != nil || !o.validateAuthorization(q) {
			oauthError(w, 400, "invalid_request")
			return
		}
		cookie, e := oauthToken()
		if e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		raw, e := packFlow(flow{digest(cookie), q.Get("code_challenge"), q.Get("state"), time.Now().Unix() + flowAge}, binding)
		if e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		o.cookie(w, cookie, flowAge)
		o.consent(w, raw, "")
		return
	case "POST":
		if r.URL.RawQuery != "" || !parseForm(w, r, 16384) {
			if r.URL.RawQuery != "" {
				oauthError(w, 400, "invalid_request")
			}
			return
		}
		raw := r.PostForm.Get("flow")
		c, e := r.Cookie(flowCookie)
		if e != nil {
			oauthError(w, 403, "invalid_request")
			return
		}
		f, valid := unpackFlow(raw, c.Value, binding)
		if !valid {
			oauthError(w, 403, "invalid_request")
			return
		}
		deny := r.PostForm.Get("deny") == "1"
		if !deny {
			if allowed, e := attempt(o.dir(), "login"); e != nil || !allowed {
				if e != nil {
					http.Error(w, "unavailable", 503)
				} else {
					w.Header().Set("Retry-After", "60")
					http.Error(w, "too many attempts", 429)
				}
				return
			}
			m, e := o.pass()
			if e != nil || !passwordOK(m, "mcp", r.PostForm.Get("passphrase")) {
				time.Sleep(time.Second)
				o.consent(w, raw, "パスフレーズが違います。")
				return
			}
		}
		code, e := oauthToken()
		if e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		if !deny {
			h := digest(raw)
			e = o.transaction(binding, func(s *oauthState) error {
				for _, g := range s.Grants {
					if eq(g.FlowHash, h) {
						return errFlow
					}
				}
				if len(s.Grants) >= 64 {
					return errors.New("too many grants")
				}
				now := time.Now().Unix()
				s.Grants = append(s.Grants, grant{Binding: binding, FlowHash: h, Challenge: f.Challenge, CodeHash: digest(code), Expires: now + grantAge, CodeExpires: now + codeAge})
				return nil
			})
			if errors.Is(e, errFlow) || errors.Is(e, errGrant) {
				oauthError(w, 403, "invalid_request")
				return
			}
			if e != nil {
				http.Error(w, "unavailable", 503)
				return
			}
			resetAttempts(o.dir(), "login")
		}
		o.cookie(w, "", -1)
		u, _ := url.Parse(o.cfg.MCP.RedirectURI)
		q := u.Query()
		q.Set("state", f.State)
		q.Set("iss", o.endpoint()+"/oauth")
		if deny {
			q.Set("error", "access_denied")
		} else {
			q.Set("code", code)
		}
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), 303)
		return
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", 405)
	}
}
func (o *OAuth) clientOK(r *http.Request) bool {
	q := r.PostForm
	id, secret, basic := r.BasicAuth()
	if basic {
		if len(q["client_secret"]) != 0 || len(q["client_id"]) != 0 {
			return false
		}
		var e error
		id, e = url.QueryUnescape(id)
		if e != nil {
			return false
		}
		secret, e = url.QueryUnescape(secret)
		if e != nil {
			return false
		}
	} else {
		if r.Header.Get("Authorization") != "" || !single(q, "client_id") || !single(q, "client_secret") {
			return false
		}
		id, secret = q.Get("client_id"), q.Get("client_secret")
	}
	return eq(id, o.cfg.MCP.ClientID) && secret != "" && eq(digest(secret), o.cfg.MCP.ClientSecretHash)
}
func (o *OAuth) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.RawQuery != "" {
		http.Error(w, "POST only, no query", 405)
		return
	}
	if !parseForm(w, r, 16384) {
		return
	}
	if !o.clientOK(r) {
		w.Header().Set("WWW-Authenticate", "Basic")
		oauthError(w, 401, "invalid_client")
		return
	}
	q := r.PostForm
	if !single(q, "resource") || q.Get("resource") != o.endpoint() || !(len(q["scope"]) == 0 || single(q, "scope") && (q.Get("scope") == "" || q.Get("scope") == scope)) || !single(q, "grant_type") {
		oauthError(w, 400, "invalid_request")
		return
	}
	kind := q.Get("grant_type")
	switch kind {
	case "authorization_code":
		if !single(q, "code") || !single(q, "redirect_uri") || !single(q, "code_verifier") || !tokenRE.MatchString(q.Get("code")) || q.Get("redirect_uri") != o.cfg.MCP.RedirectURI || !verifierRE.MatchString(q.Get("code_verifier")) {
			oauthError(w, 400, "invalid_grant")
			return
		}
	case "refresh_token":
		if !single(q, "refresh_token") || !tokenRE.MatchString(q.Get("refresh_token")) {
			oauthError(w, 400, "invalid_grant")
			return
		}
	default:
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	bind, e := o.binding()
	if e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	access, e := oauthToken()
	if e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	refresh, e := oauthToken()
	if e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	now := time.Now().Unix()
	ok := false
	ttl := int64(accessAge)
	replayed := false
	e = o.transaction(bind, func(s *oauthState) error {
		for i := range s.Grants {
			g := &s.Grants[i]
			if kind == "authorization_code" && g.CodeHash != "" && eq(g.CodeHash, digest(q.Get("code"))) && g.CodeExpires > now && eq(g.Challenge, pkce(q.Get("code_verifier"))) {
				g.CodeHash = ""
				g.Challenge = ""
				g.CodeExpires = 0
				ok = true
			} else if kind == "refresh_token" && g.RefreshHash != "" && eq(g.RefreshHash, digest(q.Get("refresh_token"))) {
				g.PreviousRefreshHash = g.RefreshHash
				ok = true
			} else if kind == "refresh_token" && g.PreviousRefreshHash != "" && eq(g.PreviousRefreshHash, digest(q.Get("refresh_token"))) {
				s.Grants = append(s.Grants[:i], s.Grants[i+1:]...)
				replayed = true
				return nil
			}
			if ok {
				g.AccessHash = digest(access)
				g.AccessExpires = now + accessAge
				if g.AccessExpires > g.Expires {
					g.AccessExpires = g.Expires
				}
				ttl = g.AccessExpires - now
				g.RefreshHash = digest(refresh)
				return nil
			}
		}
		return errGrant
	})
	if replayed || errors.Is(e, errGrant) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	if e != nil || !ok {
		http.Error(w, "unavailable", 503)
		return
	}
	jsonReply(w, 200, map[string]any{"token_type": "Bearer", "access_token": access, "expires_in": ttl, "refresh_token": refresh, "scope": scope})
}
func (o *OAuth) access(raw string) (bool, error) {
	binding, e := o.binding()
	if e != nil {
		return false, e
	}
	now := time.Now().Unix()
	ok := false
	e = o.transaction(binding, func(s *oauthState) error {
		for _, g := range s.Grants {
			if g.AccessExpires > now && eq(g.AccessHash, digest(raw)) {
				ok = true
				break
			}
		}
		if !ok {
			return errGrant
		}
		return nil
	})
	if errors.Is(e, errGrant) {
		return false, nil
	}
	return ok, e
}
func (o *OAuth) revoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.RawQuery != "" {
		http.Error(w, "POST only", 405)
		return
	}
	if !parseForm(w, r, 16384) {
		return
	}
	if !o.clientOK(r) {
		oauthError(w, 401, "invalid_client")
		return
	}
	raw := r.PostForm.Get("token")
	if !single(r.PostForm, "token") || raw == "" {
		oauthError(w, 400, "invalid_request")
		return
	}
	bind, e := o.binding()
	if e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	e = o.transaction(bind, func(s *oauthState) error {
		hash := digest(raw)
		for i, g := range s.Grants {
			if eq(g.AccessHash, hash) || eq(g.RefreshHash, hash) {
				s.Grants = append(s.Grants[:i], s.Grants[i+1:]...)
				break
			}
		}
		return nil
	})
	if e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	w.WriteHeader(200)
}
