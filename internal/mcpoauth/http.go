package mcpoauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"oneline/internal/auth"
	"oneline/internal/mcp"
	"oneline/internal/files"
)

const maxForm = 16384
const flowLifetime = 10 * time.Minute

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

type Handler struct {
	cfg Config
	base *url.URL
	binding string
	login *auth.Manager
	server *mcp.Server
	now func() time.Time
	cookie string
}
func New(c Config) (*Handler,error) {
	opt,binding,e:=c.options();if e!=nil{return nil,e}
	if e=files.PrivateDir(c.StateDir);e!=nil{return nil,e}
	login,e:=auth.Open(filepath.Join(c.StateDir,"login"),grantLifetime);if e!=nil{return nil,e}
	server,e:=mcp.New(opt);if e!=nil{return nil,e}
	return &Handler{cfg:c,base:c.baseURL(),binding:binding,login:login,server:server,now:time.Now,cookie:"oneline_mcp_flow_"+digest(c.Endpoint)[:12]},nil
}

func jsonReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func oauthError(w http.ResponseWriter, status int, code string) {
	jsonReply(w, status, map[string]string{"error": code})
}
func unavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	oauthError(w, 503, "temporarily_unavailable")
}
func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func (h *Handler) challengeValue() string {
	return `Bearer resource_metadata="` + h.cfg.ResourceMetadataURL() + `", scope="` + scope + `"`
}
func (h *Handler) challenge(w http.ResponseWriter, invalid bool) {
	v := h.challengeValue()
	if invalid {
		v += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", v)
	oauthError(w, 401, "unauthorized")
}
func method(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method == want {
		return true
	}
	w.Header().Set("Allow", want)
	http.Error(w, "Method not allowed", 405)
	return false
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	// No forwarded headers, cookies or query-string tokens are trusted for MCP.
	if r.TLS == nil || !r.TLS.HandshakeComplete || r.Host != h.base.Host || r.URL.RawPath != "" {
		http.Error(w, "Invalid HTTPS request", 403)
		return
	}
	if orig := r.Header.Values("Origin"); len(orig) > 0 && (len(orig) != 1 || orig[0] != "https://"+h.base.Host) {
		http.Error(w, "Invalid Origin", 403)
		return
	}
	path := r.URL.Path
	switch path {
	case h.base.Path + "/resource-metadata", "/.well-known/oauth-protected-resource" + h.base.Path:
		if method(w, r, "GET") {
			jsonReply(w, 200, h.cfg.ResourceMetadata())
		}
		return
	case "/.well-known/oauth-authorization-server" + h.base.Path + "/oauth", h.base.Path + "/oauth/.well-known/oauth-authorization-server", h.base.Path + "/authorization-metadata":
		if method(w, r, "GET") {
			jsonReply(w, 200, h.cfg.AuthorizationMetadata())
		}
		return
	case h.base.Path + "/authorize":
		h.authorize(w, r)
		return
	case h.base.Path + "/token":
		h.token(w, r)
		return
	case h.base.Path + "/revoke":
		h.revoke(w, r)
		return
	case h.base.Path:
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.Error(w, "Unexpected query", 400)
			return
		}
		a := r.Header.Values("Authorization")
		// Mixed authentication: only anonymous POST discovery is public.
		// Any supplied credential must still pass the original token checks.
		if len(a)==0 && r.Method==http.MethodPost {
			h.server.ServeHTTPDiscovery(w,r,scope,h.challengeValue())
			return
		}
		if len(a)!=1 || !strings.HasPrefix(strings.ToLower(a[0]),"bearer ") {
			h.challenge(w,len(a)>0);return
		}
		valid,e:=h.accessValid(a[0][7:])
		if e!=nil {unavailable(w);return}
		if !valid {h.challenge(w,true);return}
		h.server.ServeHTTPMessage(w,r,scope)
		return
	default:
		http.NotFound(w, r)
	}
}

func values(q string) (url.Values, error) {
	if len(q) > maxForm {
		return nil, errors.New("input too large")
	}
	v, e := url.ParseQuery(q)
	if e != nil {
		return nil, e
	}
	for _, a := range v {
		if len(a) != 1 {
			return nil, errors.New("duplicate parameter")
		}
	}
	return v, nil
}
func form(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		oauthError(w, 400, "invalid_request")
		return nil, false
	}
	mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || mt != "application/x-www-form-urlencoded" {
		oauthError(w, 415, "invalid_request")
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if e = r.ParseForm(); e != nil {
		oauthError(w, 400, "invalid_request")
		return nil, false
	}
	for _, a := range r.PostForm {
		if len(a) != 1 {
			oauthError(w, 400, "invalid_request")
			return nil, false
		}
	}
	return r.PostForm, true
}

type flow struct {
	Binding, State, Challenge, CookieHash string
	Expires                               int64
}

func (h *Handler) flowMAC(b []byte) []byte {
	key, _ := hex.DecodeString(h.cfg.ClientSecretHash)
	m := hmac.New(sha256.New, key)
	m.Write([]byte("oneline MCP authorization form v1\x00"))
	m.Write(b)
	return m.Sum(nil)
}
func (h *Handler) pack(f flow) (string, error) {
	b, e := json.Marshal(f)
	if e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(h.flowMAC(b)), nil
}
func (h *Handler) unpack(s, c string) (flow, bool) {
	var f flow
	if len(s) > 12000 || !tokenOK(c) {
		return f, false
	}
	a, b, ok := strings.Cut(s, ".")
	if !ok {
		return f, false
	}
	raw, e := base64.RawURLEncoding.DecodeString(a)
	if e != nil {
		return f, false
	}
	sig, e := base64.RawURLEncoding.DecodeString(b)
	if e != nil || !hmac.Equal(sig, h.flowMAC(raw)) {
		return f, false
	}
	if json.Unmarshal(raw, &f) != nil {
		return f, false
	}
	return f, f.Binding == h.binding && f.Expires > h.now().Unix() && eq(f.CookieHash, digest(c)) && tokenOK(f.Challenge)
}
func (h *Handler) cookieValue(r *http.Request) string {
	v := ""
	n := 0
	for _, c := range r.Cookies() {
		if c.Name == h.cookie {
			v = c.Value
			n++
		}
	}
	if n != 1 {
		return ""
	}
	return v
}
func (h *Handler) setCookie(w http.ResponseWriter, v string, age int) {
	http.SetCookie(w, &http.Cookie{Name: h.cookie, Value: v, Path: h.base.Path + "/authorize", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

var consent=template.Must(template.New("consent").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>oneline AI access</title></head><body><h1>Authorize oneline AI access</h1><p>Redirect URI: {{.Redirect}}</p><p>Read/search current, non-deleted memos. {{if .Append}}Append new memos.{{else}}Read-only.{{end}} Editing, deletion, and history access are not permitted.</p>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="flow" value="{{.Flow}}"><label>AI access passphrase <input type="password" name="passphrase" autocomplete="current-password" required></label><p><button type="submit" name="decision" value="allow">allow</button> <button type="submit" name="decision" value="deny" formnovalidate>deny</button></p></form></body></html>`))

func (h *Handler) page(w http.ResponseWriter, status int, f, errText string) {
	// no-referrer would make a browser form POST send Origin: null.
	// Keep referrers private across origins while allowing same-origin consent.
	w.Header().Set("Referrer-Policy", "same-origin")
	// Some browsers enforce form-action on the 303 redirect as well as
	// on the POST. Permit only the pre-registered HTTPS callback in
	// addition to self; the actual form still posts locally.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self' "+h.cfg.RedirectURI+"; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = consent.Execute(w, map[string]any{"Redirect": h.cfg.RedirectURI, "Append":h.cfg.AllowAppend, "Action": h.base.Path + "/authorize", "Flow": f, "Error": errText})
}
func (h *Handler) redirect(w http.ResponseWriter, r *http.Request, f flow, code, errCode string) {
	u, _ := url.Parse(h.cfg.RedirectURI)
	q := url.Values{"state": {f.State}, "iss": {h.cfg.Issuer()}}
	if code != "" {
		q.Set("code", code)
	} else {
		q.Set("error", errCode)
	}
	u.RawQuery = q.Encode()
	h.setCookie(w, "", -1)
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}
func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		q, e := values(r.URL.RawQuery)
		if e != nil {
			oauthError(w, 400, "invalid_request")
			return
		}
		if q.Get("client_id") != h.cfg.ClientID || q.Get("redirect_uri") != h.cfg.RedirectURI || q.Get("response_type") != "code" || q.Get("resource") != h.cfg.Endpoint || q.Get("code_challenge_method") != "S256" || !tokenOK(q.Get("code_challenge")) || q.Get("state") == "" || len(q.Get("state")) > 2048 || (q.Get("response_mode") != "" && q.Get("response_mode") != "query") || (q.Get("scope") != "" && q.Get("scope") != scope) {
			oauthError(w, 400, "invalid_request")
			return
		}
		nonce, e := randomToken()
		if e != nil {
			unavailable(w)
			return
		}
		f, e := h.pack(flow{Binding: h.binding, State: q.Get("state"), Challenge: q.Get("code_challenge"), CookieHash: digest(nonce), Expires: h.now().Add(flowLifetime).Unix()})
		if e != nil {
			unavailable(w)
			return
		}
		h.setCookie(w, nonce, int(flowLifetime.Seconds()))
		h.page(w, 200, f, "")
	case "POST":
		q, ok := form(w, r)
		if !ok {
			return
		}
		f,valid:=h.unpack(q.Get("flow"),h.cookieValue(r))
		if !valid {http.Error(w,"Authorization form expired or invalid; restart connection",403);return}
		if q.Get("decision") == "deny" {
			h.redirect(w, r, f, "", "access_denied")
			return
		}
		if q.Get("decision") != "allow" {
			oauthError(w, 400, "invalid_request")
			return
		}
		session, expires, e := h.login.Login("mcp",q.Get("passphrase"))
		if errors.Is(e, auth.ErrDenied) {
			h.page(w, 401, q.Get("flow"), "Incorrect passphrase.")
			return
		}
		if errors.Is(e, auth.ErrRate) {
			w.Header().Set("Retry-After", "60")
			h.page(w, 429, q.Get("flow"), "Too many attempts.")
			return
		}
		if e != nil {
			unavailable(w)
			return
		}

		code, e := h.issueCode(f.Challenge, session, expires)
		if e != nil {
			_ = h.login.Logout(session)
			unavailable(w)
			return
		}
		h.redirect(w, r, f, code, "")
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", 405)
	}
}
func (h *Handler) authenticatedClient(r *http.Request, q url.Values) bool {
	id, secret := q.Get("client_id"), q.Get("client_secret")
	if a := r.Header.Values("Authorization"); len(a) > 0 {
		if len(a) != 1 || secret != "" || id != "" {
			return false
		}
		var ok bool
		id, secret, ok = r.BasicAuth()
		if !ok {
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
	}
	return id==h.cfg.ClientID && len(secret)<=1024 && eq(digest(secret),h.cfg.ClientSecretHash)
}
func (h *Handler) clientError(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="oneline OAuth"`)
	oauthError(w, 401, "invalid_client")
}
func pkce(v string) string {
	b := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func (h *Handler) token(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "POST") {
		return
	}
	q, ok := form(w, r)
	if !ok {
		return
	}
	if !h.authenticatedClient(r,q) {
		h.clientError(w)
		return
	}
	if q.Get("resource") != h.cfg.Endpoint {
		oauthError(w, 400, "invalid_target")
		return
	}
	if q.Get("scope") != "" && q.Get("scope") != scope {
		oauthError(w, 400, "invalid_scope")
		return
	}
	codeMode := q.Get("grant_type") == "authorization_code"
	var raw string
	switch q.Get("grant_type") {
	case "authorization_code":
		raw = q.Get("code")
		if q.Get("redirect_uri") != h.cfg.RedirectURI || !verifierPattern.MatchString(q.Get("code_verifier")) {
			oauthError(w, 400, "invalid_grant")
			return
		}
	case "refresh_token":
		raw = q.Get("refresh_token")
	default:
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	if !tokenOK(raw) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	token, e := randomToken()
	if e != nil {
		unavailable(w)
		return
	}
	refresh, e := randomToken()
	if e != nil {
		unavailable(w)
		return
	}
	ttl := int64(0)
	accepted := false
	e = h.transaction(func(s *state) (bool, error) {
		for i := range s.Grants {
			g := &s.Grants[i]
			if g.Binding != h.binding {
				continue
			}
			hash := digest(raw)
			if !codeMode && g.PreviousRefreshHash == hash { // immediate replay of a rotated refresh revokes the family
				s.Grants = append(s.Grants[:i], s.Grants[i+1:]...)
				return true, nil
			}
			if codeMode && g.CodeHash != hash || !codeMode && g.RefreshHash != hash {
				continue
			}
			if codeMode && (g.CodeExpires <= h.now().Unix() || !eq(pkce(q.Get("code_verifier")), g.Challenge)) {
				return false, nil
			}
			valid, e := h.validGrant(*g)
			if e != nil {
				return false, e
			}
			if !valid {
				return false, nil
			}
			expiry := h.now().Add(accessLifetime).Unix()
			if expiry > g.Expires {
				expiry = g.Expires
			}
			ttl = expiry - h.now().Unix()
			if ttl <= 0 {
				return false, nil
			}
			g.CodeHash = ""
			g.CodeExpires = 0
			g.Challenge = ""
			g.AccessHash = digest(token)
			g.AccessExpires = expiry
			g.PreviousRefreshHash = g.RefreshHash
			g.RefreshHash = digest(refresh)
			accepted = true
			return true, nil
		}
		return false, nil
	})
	if e != nil {
		unavailable(w)
		return
	}
	if !accepted {
		oauthError(w, 400, "invalid_grant")
		return
	}
	jsonReply(w, 200, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": ttl, "refresh_token": refresh, "scope": scope})
}
func (h *Handler) revoke(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "POST") {
		return
	}
	q, ok := form(w, r)
	if !ok {
		return
	}
	if !h.authenticatedClient(r,q) {
		h.clientError(w)
		return
	}
	raw := q.Get("token")
	if tokenOK(raw) {
		hash := digest(raw)
		e := h.transaction(func(s *state) (bool, error) {
			for i, g := range s.Grants {
				if g.Binding == h.binding && (hash == g.AccessHash || hash == g.RefreshHash || hash == g.PreviousRefreshHash) {
					s.Grants = append(s.Grants[:i], s.Grants[i+1:]...)
					return true, nil
				}
			}
			return false, nil
		})
		if e != nil {
			unavailable(w)
			return
		}
	}
	w.WriteHeader(200)
}
