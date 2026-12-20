package mcpoauth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"oneline/internal/auth"
	"oneline/internal/files"
)

const grantLifetime = 90 * 24 * time.Hour
const codeLifetime = 2 * time.Minute
const accessLifetime = time.Hour
const maxGrants = 64
const maxState = 256 << 10

type grant struct {
	Binding             string
	Session             string // separate internal auth session; never sent to client
	Expires             int64
	Challenge           string
	CodeHash            string
	CodeExpires         int64
	AccessHash          string
	AccessExpires       int64
	RefreshHash         string
	PreviousRefreshHash string
}
type state struct {
	Version int
	Grants  []grant
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	_, e := rand.Read(b)
	if e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func tokenOK(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, e := base64.RawURLEncoding.DecodeString(s)
	return e == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}
func writeState(path string,v state)error{
	b,e:=json.Marshal(v);if e!=nil{return e}
	if len(b)>maxState{return errors.New("state too large")}
	return files.AtomicWrite(path,b)
}

// All grant mutations are serialized across CGI processes. State is bounded;
// requests rejected before authentication cannot create persistent records.
func (h *Handler) transaction(fn func(*state) (bool, error)) error {
	if e:=files.PrivateDir(h.cfg.StateDir);e!=nil{return e}
	unlock,e:=files.Lock(filepath.Join(h.cfg.StateDir,".lock"),true);if e!=nil{return e};defer unlock()
	path := filepath.Join(h.cfg.StateDir, "grants.json")
	s := state{Version: 1}
	b, e := files.Read(path, maxState)
	if e == nil {
		if e = json.Unmarshal(b, &s); e != nil {
			return e
		}
		if s.Version != 1 || len(s.Grants) > maxGrants {
			return errors.New("invalid grant state")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	now := h.now().Unix()
	keep := s.Grants[:0]
	changed := false
	for _, g := range s.Grants {
		if g.Binding != h.binding || g.Expires <= now || (g.CodeHash != "" && g.CodeExpires <= now) {
			changed = true
			continue
		}
		keep = append(keep, g)
	}
	s.Grants = keep
	dirty, e := fn(&s)
	if e != nil {
		return e
	}
	if changed || dirty {
		return writeState(path, s)
	}
	return nil
}
func (h *Handler) validGrant(g grant) (bool, error) { return h.login.Validate(g.Session) }

// SetPassphrase uses separate credentials from the browser interface; resetting
// these credentials revokes all MCP authorizations (including refresh tokens).
func SetPassphrase(c Config, pass string) error {
	if _, _, e := c.options(); e != nil {
		return e
	}
	if e := files.EnsureDir(c.StateDir); e != nil {
		return e
	}
	if e := files.PrivateDir(c.StateDir); e != nil {
		return e
	}
	return auth.SetLogin(filepath.Join(c.StateDir, "login"), "mcp", pass)
}
func (h *Handler) issueCode(challenge string, session string, expires time.Time) (string, error) {
	code, e := randomToken()
	if e != nil {
		return "", e
	}
	e = h.transaction(func(s *state) (bool, error) {
		// Reauthorization after credential rotation must not be blocked by
		// old records. Remove only grants whose separate sessions are invalid.
		keep := s.Grants[:0]
		for _, g := range s.Grants {
			valid, e := h.validGrant(g)
			if e != nil {
				return false, e
			}
			if valid {
				keep = append(keep, g)
			}
		}
		s.Grants = keep
		if len(s.Grants) >= maxGrants {
			return false, errors.New("too many active grants")
		}
		s.Grants = append(s.Grants, grant{Binding: h.binding, Session: session, Expires: expires.Unix(), Challenge: challenge, CodeHash: digest(code), CodeExpires: h.now().Add(codeLifetime).Unix()})
		return true, nil
	})
	if e != nil {
		return "", e
	}
	return code, nil
}

// Access tokens identify an explicitly configured, still-valid grant.
func(h *Handler) accessValid(raw string)(bool,error){
	if !tokenOK(raw){return false,nil}
	hash:=digest(raw)
	valid:=false
	e:=h.transaction(func(s *state)(bool,error){
		for _,g:=range s.Grants{
			if g.AccessHash==hash&&g.AccessExpires>h.now().Unix(){
				var e error
				valid,e=h.validGrant(g);return false,e
			}
		}
		return false,nil
	})
	return valid,e
}
