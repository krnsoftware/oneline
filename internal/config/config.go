// Package config resolves the single private data root. No path is derived from
// a client request or a relative working directory.
package config

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"oneline/internal/files"
)
type Config struct {
	BaseURL string `json:"base_url"`
	Root string `json:"-"`
	URL *url.URL `json:"-"`
}
var scriptPath=regexp.MustCompile(`^/[A-Za-z0-9/._-]+/index\.cgi$`)
func CanonicalHTTPS(s string) (*url.URL,error) {
	u,e:=url.Parse(s)
	if e!=nil || u.Scheme!="https" || u.Hostname()=="" || u.Host!=strings.ToLower(u.Host) || u.User!=nil || u.RawQuery!="" || u.ForceQuery || u.Fragment!="" || u.RawPath!="" || u.Opaque!="" || strings.ContainsAny(s,"\"\\ \r\n\t") || filepath.Clean(u.Path)!=u.Path || u.String()!=s {return nil,errors.New("canonical HTTPS URL required")}
	return u,nil
}
func Load(path string) (Config,error) {
	var c Config
	if !filepath.IsAbs(path) || filepath.Base(path)!="oneline.json" { return c,errors.New("absolute path to private oneline.json required") }
	root,e:=filepath.EvalSymlinks(filepath.Dir(path))
	if e!=nil { return c,e }
	if e=files.PrivateDir(root);e!=nil{return c,e}
	b,e:=files.Read(filepath.Join(root,"oneline.json"),8192)
	if e!=nil {return c,e}
	d:=json.NewDecoder(strings.NewReader(string(b)));d.DisallowUnknownFields()
	if e=d.Decode(&c);e!=nil{return c,e}
	if d.Decode(new(any))!=io.EOF{return c,errors.New("unexpected configuration data")}
	c.Root=root;c.URL,e=CanonicalHTTPS(c.BaseURL)
	if e!=nil{return c,e}
	if !scriptPath.MatchString(c.URL.Path) && c.URL.Path!="/index.cgi" {return c,errors.New("base_url must end with /index.cgi")}
	return c,nil
}
func within(parent,child string) bool {
	r,e:=filepath.Rel(parent,child)
	return e==nil && r!=".." && !strings.HasPrefix(r,".."+string(os.PathSeparator))
}
func CheckOutside(root, public string) error {
	if !filepath.IsAbs(public) {return errors.New("absolute public directory required")}
	p,e:=filepath.EvalSymlinks(public)
	if e!=nil{return e}
	if within(p,root)||within(root,p) {return errors.New("private root overlaps public directory")}
	return nil
}
func LoadCGI() (Config,error) {
	c,e:=Load(os.Getenv("ONELINE_CONFIG"))
	if e!=nil{return c,e}
	if e=CheckOutside(c.Root,os.Getenv("DOCUMENT_ROOT"));e!=nil{return c,e}
	if s:=os.Getenv("SCRIPT_FILENAME");s!="" {
		if e=CheckOutside(c.Root,filepath.Dir(s));e!=nil{return c,e}
	}
	return c,nil
}
func (c Config) Init() error {
	for _,n:=range []string{"data","edits","private"}{
		if e:=files.EnsureDir(filepath.Join(c.Root,n));e!=nil{return e}
	}
	return files.EnsureDir(filepath.Join(c.Root,"private","sessions"))
}
func (c Config) Private() string {return filepath.Join(c.Root,"private")}
func (c Config) PostPath() string {return filepath.Join(filepath.Dir(c.URL.Path),"post.cgi")}
func (c Config) MCPPath() string {return filepath.Join(filepath.Dir(c.URL.Path),"mcp.cgi")}
func (c Config) CheckRequest(r *http.Request,path string) bool {
	return r.TLS!=nil && r.TLS.HandshakeComplete && r.Host==c.URL.Host && r.URL.Path==path && r.URL.RawPath==""
}
func (c Config) SameOrigin(r *http.Request) bool {
	orig:=r.Header.Values("Origin")
	if len(orig)>0 {return len(orig)==1 && orig[0]=="https://"+c.URL.Host}
	// CSRF token is independently checked for browser mutations. CLI Shortcuts
	// may omit Origin and instead must supply their append-only secret.
	return true
}
