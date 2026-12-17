package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const version = "0.2.0"

var pathname = regexp.MustCompile(`^/[A-Za-z0-9/._-]+$`)
var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var clientName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

type Config struct {
	BaseURL                                    string     `json:"base_url"`
	StorageDir                                 string     `json:"storage_dir"`
	MCP                                        *MCPConfig `json:"mcp,omitempty"`
	root, origin, indexPath, postPath, mcpPath string
}
type MCPConfig struct {
	ClientID         string `json:"client_id"`
	ClientSecretHash string `json:"client_secret_sha256"`
	RedirectURI      string `json:"redirect_uri"`
	AllowAppend      bool   `json:"allow_append"`
	AllowUpdate      bool   `json:"allow_update"`
}

func realDir(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", errors.New("absolute directory required")
	}
	p, e := filepath.EvalSymlinks(p)
	if e != nil {
		return "", e
	}
	s, e := os.Stat(p)
	if e != nil {
		return "", e
	}
	if !s.IsDir() {
		return "", errors.New("directory required")
	}
	return p, nil
}
func within(parent, child string) bool {
	rel, e := filepath.Rel(parent, child)
	return e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
func checkPrivate(path string, dir bool) error {
	s, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if (dir && !s.IsDir()) || (!dir && !s.Mode().IsRegular()) || s.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("invalid private file/directory: %s", filepath.Base(path))
	}
	return nil
}
func privateRead(path string, max int64) ([]byte, error) {
	if e := checkPrivate(path, false); e != nil {
		return nil, e
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e == nil && int64(len(b)) > max {
		e = errors.New("file too large")
	}
	return b, e
}
func canonicalURL(s string) (*url.URL, error) {
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || !pathname.MatchString(u.Path) || u.Port() == "443" || u.String() != s || filepath.Clean(u.Path) != u.Path {
		return nil, errors.New("invalid canonical HTTPS URL")
	}
	return u, nil
}
func loadConfig(path, documentRoot string) (*Config, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("ONELINE_CONFIG must be an absolute private file")
	}
	actual, e := filepath.EvalSymlinks(path)
	if e != nil {
		return nil, e
	}
	if filepath.Clean(path) != actual {
		return nil, errors.New("configuration cannot be a symlink")
	}
	if documentRoot == "" {
		return nil, errors.New("DOCUMENT_ROOT required (for CLI use -document-root)")
	}
	doc, e := realDir(documentRoot)
	if e != nil {
		return nil, e
	}
	if within(doc, actual) {
		return nil, errors.New("configuration must be outside web root")
	}
	b, e := privateRead(actual, 65536)
	if e != nil {
		return nil, e
	}
	var c Config
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return nil, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("extra config data")
	}
	u, e := canonicalURL(c.BaseURL)
	if e != nil || !strings.HasSuffix(u.Path, "/index.cgi") {
		return nil, errors.New("base_url must be canonical HTTPS index.cgi URL")
	}
	c.indexPath = u.Path
	c.origin = u.Scheme + "://" + u.Host
	prefix := strings.TrimSuffix(u.Path, "index.cgi")
	c.postPath = prefix + "post.cgi"
	c.mcpPath = prefix + "mcp.cgi"
	p := c.StorageDir
	if p == "" {
		return nil, errors.New("storage_dir required")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(filepath.Dir(actual), p)
	}
	root, e := realDir(p)
	if e != nil {
		return nil, e
	}
	if root != filepath.Clean(p) || within(doc, root) || within(root, doc) {
		return nil, errors.New("storage must be outside web root, with no symlink")
	}
	if e = checkPrivate(root, true); e != nil {
		return nil, e
	}
	c.root = root
	for _, d := range []string{"data", "edits", "private", "private/sessions"} {
		if e = checkPrivate(filepath.Join(root, d), true); e != nil {
			return nil, e
		}
	}
	if c.MCP != nil {
		if !clientName.MatchString(c.MCP.ClientID) || !hex64.MatchString(c.MCP.ClientSecretHash) {
			return nil, errors.New("invalid MCP client")
		}
		if _, e = canonicalURL(c.MCP.RedirectURI); e != nil {
			return nil, errors.New("invalid MCP redirect URI")
		}
		if e = checkPrivate(filepath.Join(root, "mcp"), true); e != nil {
			return nil, e
		}
	}
	return &c, nil
}
