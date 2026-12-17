package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const sessionAge = 90 * 24 * time.Hour
const cookieName = "oneline_session"

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func pbkdf2(password, salt []byte, iterations, n int, h func() hash.Hash) []byte {
	mac := hmac.New(h, password)
	size := mac.Size()
	out := make([]byte, 0, n+size)
	for i := uint32(1); len(out) < n; i++ {
		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], i)
		mac.Reset()
		mac.Write(salt)
		mac.Write(ctr[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for j := 1; j < iterations; j++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for k := range t {
				t[k] ^= u[k]
			}
		}
		out = append(out, t...)
	}
	return out[:n]
}
func readKV(path string) (map[string]string, error) {
	b, e := privateRead(path, 65536)
	if e != nil {
		return nil, e
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.SplitN(line, "=", 2)
		if len(p) == 2 {
			m[strings.TrimSpace(p[0])] = strings.TrimSpace(p[1])
		}
	}
	return m, nil
}
func writeAtomic(path string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e != nil {
		f.Close()
		return e
	}
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func makePassword(user, pw string) ([]byte, error) {
	if len(pw) < 15 || len(pw) > 4096 || user == "" || strings.ContainsAny(user, "\r\n\x00") {
		return nil, errors.New("invalid username/passphrase (15 characters minimum)")
	}
	salt, e := randomHex(16)
	if e != nil {
		return nil, e
	}
	raw, _ := hex.DecodeString(salt)
	id, e := randomHex(16)
	if e != nil {
		return nil, e
	}
	const iterations = 600000
	d := hex.EncodeToString(pbkdf2([]byte(pw), raw, iterations, 32, sha256.New))
	return []byte(fmt.Sprintf("username=%s\nalgorithm=pbkdf2-hmac-sha256\niterations=%d\nsalt=%s\npassword_hash=%s\nauth_id=%s\n", user, iterations, salt, d, id)), nil
}
func passwordOK(m map[string]string, user, pw string) bool {
	if !eq(user, m["username"]) || len(pw) > 4096 || m["auth_id"] == "" {
		return false
	}
	salt, e := hex.DecodeString(m["salt"])
	if e != nil || len(salt) < 16 || len(salt) > 64 {
		return false
	}
	n, e := strconv.Atoi(m["iterations"])
	if e != nil || n < 10000 || n > 2000000 {
		return false
	}
	var h func() hash.Hash
	switch m["algorithm"] {
	case "pbkdf2-hmac-sha1":
		h = sha1.New
	case "pbkdf2-hmac-sha256":
		h = sha256.New
	default:
		return false
	}
	return eq(hex.EncodeToString(pbkdf2([]byte(pw), salt, n, 32, h)), m["password_hash"])
}

type Auth struct{ root, path string }

func (a Auth) conf() (map[string]string, error) {
	return readKV(filepath.Join(a.root, "private", "auth.conf"))
}
func (a Auth) login(user, pw string) bool {
	m, e := a.conf()
	return e == nil && passwordOK(m, user, pw)
}
func (a Auth) sessionPath(s string) string {
	return filepath.Join(a.root, "private", "sessions", digest(s)+".session")
}
func (a Auth) create(w http.ResponseWriter) error {
	m, e := a.conf()
	if e != nil || m["auth_id"] == "" {
		return errors.New("auth unavailable")
	}
	entries, _ := os.ReadDir(filepath.Join(a.root, "private", "sessions"))
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".session") {
			continue
		}
		path := filepath.Join(a.root, "private", "sessions", entry.Name())
		if b, e := privateRead(path, 4096); e == nil {
			l := strings.Split(string(b), "\n")
			if len(l) >= 2 {
				if n, e := strconv.ParseInt(l[0], 10, 64); e == nil && n <= time.Now().Unix() {
					_ = os.Remove(path)
				}
			}
		}
	}
	tok, e := randomHex(32)
	if e != nil {
		return e
	}
	expiry := time.Now().Add(sessionAge)
	p := a.sessionPath(tok)
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = fmt.Fprintf(f, "%d\n%s\n", expiry.Unix(), m["auth_id"])
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: a.path, Expires: expiry, MaxAge: int(sessionAge.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return nil
}
func (a Auth) session(r *http.Request) string {
	c, e := r.Cookie(cookieName)
	if e != nil || !hex64.MatchString(c.Value) {
		return ""
	}
	b, e := privateRead(a.sessionPath(c.Value), 4096)
	if e != nil {
		return ""
	}
	l := strings.Split(string(b), "\n")
	if len(l) < 2 {
		return ""
	}
	exp, e := strconv.ParseInt(l[0], 10, 64)
	if e != nil || exp <= time.Now().Unix() {
		return ""
	}
	m, e := a.conf()
	if e != nil || m["auth_id"] == "" || !eq(l[1], m["auth_id"]) {
		return ""
	}
	return c.Value
}
func (a Auth) logout(w http.ResponseWriter, tok string) {
	_ = os.Remove(a.sessionPath(tok))
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: a.path, MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
func csrf(token string) string { return digest("oneline-csrf-v1:" + token) }

// A small cross-process, per-endpoint attempt budget. No addresses or
// passwords are recorded; on shared hosting this is deliberately global.
func attempt(dir, name string) (allowed bool, e error) {
	p := filepath.Join(dir, name+".attempts")
	e = lock(filepath.Join(dir, name+".rate.lock"), true, func() error {
		now := time.Now().Unix()
		var start int64
		var count int
		b, e := privateRead(p, 1024)
		if e == nil {
			if _, e = fmt.Sscanf(string(b), "%d %d", &start, &count); e != nil {
				return e
			}
		} else if !os.IsNotExist(e) {
			return e
		}
		if now-start >= 60 || now < start {
			start = now
			count = 0
		}
		if count >= 10 {
			return nil
		}
		if e = writeAtomic(p, []byte(fmt.Sprintf("%d %d\n", start, count+1))); e != nil {
			return e
		}
		allowed = true
		return nil
	})
	return
}
func resetAttempts(dir, name string) {
	_ = lock(filepath.Join(dir, name+".rate.lock"), true, func() error {
		e := os.Remove(filepath.Join(dir, name+".attempts"))
		if os.IsNotExist(e) {
			return nil
		}
		return e
	})
}
