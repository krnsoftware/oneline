package main

import (
	"bytes"
	"embed"
	"errors"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed web/*
var webFiles embed.FS
var urlRE = regexp.MustCompile(`https?://[^\s<>"']+`)

func linkify(s string) template.HTML {
	var b strings.Builder
	start := 0
	for _, m := range urlRE.FindAllStringIndex(s, -1) {
		b.WriteString(html.EscapeString(s[start:m[0]]))
		u := html.EscapeString(s[m[0]:m[1]])
		b.WriteString("<a href=\"" + u + "\" target=\"_blank\" rel=\"noopener noreferrer\" referrerpolicy=\"no-referrer\">" + u + "</a>")
		start = m[1]
	}
	b.WriteString(html.EscapeString(s[start:]))
	return template.HTML(b.String())
}

var templates = template.Must(template.New("web").Funcs(template.FuncMap{
	"flag": func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	},
	"display": displayTime, "inline": inlineTime, "versions": versions, "linkify": linkify,
	"script": func(name string) template.JS {
		switch name {
		case "app.js", "added.js", "select.js":
			b, _ := webFiles.ReadFile("web/" + name)
			return template.JS(b)
		}
		return ""
	},
}).ParseFS(webFiles, "web/index.html"))

type memoView struct {
	Memo                 Memo
	Query, CSRF          string
	History, ShowDeleted bool
}
type pageView struct {
	Query, CSRF, AddedID                        string
	History, ShowDeleted, SearchActive, HasMore bool
	Memos                                       []memoView
	Undo                                        *memoView
}
type loginView struct {
	Setup bool
	Error string
}
type App struct {
	cfg   *Config
	store Store
	auth  Auth
	oauth *OAuth
}

func newApp(c *Config) *App {
	a := &App{cfg: c, store: Store{c.root}, auth: Auth{c.root, strings.TrimSuffix(c.indexPath, "index.cgi")}}
	if c.MCP != nil {
		a.oauth = &OAuth{cfg: c, store: a.store}
	}
	return a
}
func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}
func htmlPage(w http.ResponseWriter, status int, name string, v any) {
	var b bytes.Buffer
	if e := templates.ExecuteTemplate(&b, name, v); e != nil {
		http.Error(w, "render failed", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	w.Write(b.Bytes())
}
func parseForm(w http.ResponseWriter, r *http.Request, max int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if e := r.ParseMultipartForm(max); e != nil {
			http.Error(w, "invalid or too large form", 400)
			return false
		}
		defer r.MultipartForm.RemoveAll()
	} else if e := r.ParseForm(); e != nil {
		http.Error(w, "invalid or too large form", 400)
		return false
	}
	return true
}
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	if r.TLS == nil || !r.TLS.HandshakeComplete || "https://"+r.Host != a.cfg.origin {
		http.Error(w, "HTTPS and configured host required", 403)
		return
	}
	if r.URL.RawPath != "" {
		http.Error(w, "invalid path", 400)
		return
	}
	switch r.URL.Path {
	case a.cfg.indexPath, strings.TrimSuffix(a.cfg.indexPath, "index.cgi"):
		a.index(w, r)
	case a.cfg.postPath:
		a.shortcut(w, r)
	default:
		if r.URL.Path == a.cfg.mcpPath || strings.HasPrefix(r.URL.Path, a.cfg.mcpPath+"/") {
			if a.oauth == nil {
				http.Error(w, "MCP disabled", 503)
				return
			}
			a.oauth.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}
}
func (a *App) index(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "POST" {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", 405)
		return
	}
	if r.Method == "POST" {
		if o := r.Header.Get("Origin"); o != "" && o != a.cfg.origin {
			http.Error(w, "forbidden origin", 403)
			return
		}
		if !parseForm(w, r, 65536) {
			return
		}
	} else {
		if e := r.ParseForm(); e != nil {
			http.Error(w, "invalid query", 400)
			return
		}
	}
	f := r.Form
	if r.Method == "POST" {
		f = r.PostForm
	}
	action := oneLine(f.Get("action"))
	partial := f.Get("partial") == "1"
	ajax := r.Method == "POST" && action == "add_ajax"
	tok := a.auth.session(r)
	if _, e := a.auth.conf(); e != nil {
		if ajax || partial {
			http.Error(w, "auth unavailable", 503)
			return
		}
		htmlPage(w, 503, "login", loginView{Setup: true})
		return
	}
	if r.Method == "POST" && action == "login" {
		if allowed, e := attempt(a.cfg.root+"/private", "login"); e != nil || !allowed {
			if e != nil {
				http.Error(w, "login unavailable", 503)
			} else {
				w.Header().Set("Retry-After", "60")
				http.Error(w, "too many attempts", 429)
			}
			return
		}
		loggedIn := false
		e := lock(a.cfg.root+"/private/auth.lock", false, func() error {
			if !a.auth.login(oneLine(f.Get("username")), f.Get("password")) {
				return nil
			}
			if e := a.auth.create(w); e != nil {
				return e
			}
			loggedIn = true
			return nil
		})
		if e != nil {
			http.Error(w, "login failed", 503)
			return
		}
		if !loggedIn {
			time.Sleep(time.Second)
			htmlPage(w, 200, "login", loginView{Error: "name または password が違います。"})
			return
		}
		resetAttempts(a.cfg.root+"/private", "login")
		http.Redirect(w, r, a.cfg.indexPath, 303)
		return
	}
	if tok == "" {
		if partial || ajax {
			http.Error(w, "login required", 401)
			return
		}
		htmlPage(w, 200, "login", loginView{})
		return
	}
	csrfToken := csrf(tok)
	q := Search{Query: oneLine(f.Get("q")), History: f.Get("history") == "1", Deleted: f.Get("show_deleted") == "1" || f.Get("deleted_only") == "1", Limit: 101}
	renderView := func(m Memo) memoView { return memoView{m, q.Query, csrfToken, q.History, q.Deleted} }
	if r.Method == "POST" {
		if !eq(f.Get("csrf"), csrfToken) {
			http.Error(w, "invalid CSRF token; reload", 403)
			return
		}
		switch action {
		case "logout":
			a.auth.logout(w, tok)
			http.Redirect(w, r, a.cfg.indexPath, 303)
			return
		case "add", "add_ajax":
			m, e := a.store.append(f.Get("memo"))
			if e != nil {
				if errors.Is(e, errEmpty) {
					if ajax {
						http.Error(w, "empty memo", 422)
						return
					}
					http.Redirect(w, r, a.cfg.indexPath, 303)
					return
				}
				http.Error(w, "save failed", 400)
				return
			}
			if ajax {
				m, ok := matching(m, q)
				if ok {
					fragment(w, 201, []memoView{renderView(m)}, false)
				} else {
					fragment(w, 201, nil, false)
				}
				return
			}
			http.Redirect(w, r, a.cfg.indexPath+"?added="+m.ID+"#m-"+m.ID, 303)
			return
		case "edit", "delete", "restore":
			id := oneLine(f.Get("id"))
			act := map[string]string{"edit": "E", "delete": "D", "restore": "R"}[action]
			_, e := a.store.change(id, act, f.Get("memo"), f.Get("revision"))
			if e != nil {
				if errors.Is(e, errConflict) {
					http.Error(w, "memo changed; reload", 409)
					return
				}
				if errors.Is(e, errNotFound) {
					http.Error(w, "memo not found", 404)
					return
				}
				http.Error(w, "save failed", 400)
				return
			}
			qs := url.Values{}
			if v := oneLine(f.Get("return_q")); v != "" {
				qs.Set("q", v)
			}
			if f.Get("return_history") == "1" {
				qs.Set("history", "1")
			}
			if f.Get("return_show_deleted") == "1" {
				qs.Set("show_deleted", "1")
			}
			if action == "delete" {
				qs.Set("deleted", id)
			}
			dest := a.cfg.indexPath
			if len(qs) > 0 {
				dest += "?" + qs.Encode()
			}
			if action != "delete" {
				dest += "#m-" + id
			}
			http.Redirect(w, r, dest, 303)
			return
		default:
			http.Redirect(w, r, a.cfg.indexPath, 303)
			return
		}
	}
	if partial {
		q.Offset, _ = strconv.Atoi(f.Get("offset"))
		if q.Offset < 0 {
			q.Offset = 0
		}
	}
	ms, e := a.store.list(q)
	if e != nil {
		http.Error(w, "read failed", 500)
		return
	}
	more := len(ms) > 100
	if more {
		ms = ms[:100]
	}
	vs := make([]memoView, len(ms))
	for i, m := range ms {
		vs[i] = renderView(m)
	}
	if partial {
		fragment(w, 200, vs, more)
		return
	}
	v := pageView{Query: q.Query, CSRF: csrfToken, History: q.History, ShowDeleted: q.Deleted, SearchActive: q.Query != "" || q.History || q.Deleted, HasMore: more, Memos: vs}
	if id := f.Get("added"); memoID.MatchString(id) {
		v.AddedID = id
	}
	if id := f.Get("deleted"); memoID.MatchString(id) {
		if m, e := a.store.get(id); e == nil && m.Deleted {
			u := renderView(m)
			v.Undo = &u
		}
	}
	htmlPage(w, 200, "page", v)
}
func fragment(w http.ResponseWriter, status int, ms []memoView, more bool) {
	var b bytes.Buffer
	for _, m := range ms {
		if e := templates.ExecuteTemplate(&b, "memo", m); e != nil {
			http.Error(w, "render failed", 500)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Oneline-Count", strconv.Itoa(len(ms)))
	moreValue := "0"
	if more {
		moreValue = "1"
	}
	w.Header().Set("X-Oneline-Has-More", moreValue)
	w.WriteHeader(status)
	w.Write(b.Bytes())
}
func (a *App) shortcut(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST only", 405)
		return
	}
	if r.ContentLength > 32768 {
		http.Error(w, "request too large", 413)
		return
	}
	m, e := readKV(a.cfg.root + "/private/shortcut.conf")
	if e != nil {
		http.Error(w, "shortcut token is not configured", 503)
		return
	}
	tok := r.Header.Get("X-Oneline-Token")
	if tok == "" || !eq(digest(tok), m["token_hash"]) {
		time.Sleep(time.Second)
		http.Error(w, "forbidden", 403)
		return
	}
	if !parseForm(w, r, 32768) {
		return
	}
	body := oneLine(r.PostForm.Get("memo"))
	if body == "" {
		http.Error(w, "memo is empty", 400)
		return
	}
	if len(body) > maxMemoBytes {
		http.Error(w, "memo is too large", 413)
		return
	}
	memo, e := a.store.append(body)
	if e != nil {
		http.Error(w, "save failed", 500)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(201)
	w.Write([]byte("OK\t" + memo.ID + "\t" + memo.Time + "\n"))
}
