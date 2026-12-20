// Package mcpoauth implements a stateless HTTP MCP endpoint with one
// explicitly configured OAuth client and independent credentials.
package mcpoauth

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"oneline/internal/config"
	"oneline/internal/files"
	"oneline/internal/mcp"
	"oneline/internal/store"
)
const scope="oneline:access"
var safeClient=regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
var redirectPath=regexp.MustCompile(`^/[A-Za-z0-9/._-]+$`)
type Config struct{
	ClientID string `json:"client_id"`
	ClientSecretHash string `json:"client_secret_sha256"`
	RedirectURI string `json:"redirect_uri"`
	AllowAppend bool `json:"allow_append"`
	Endpoint string `json:"-"`
	StateDir string `json:"-"`
	base config.Config
}
func Load(base config.Config)(Config,error){
	var c Config
	if e:=files.PrivateDir(base.Private());e!=nil{return c,e}
	b,e:=files.Read(filepath.Join(base.Private(),"mcp.json"),8192);if e!=nil{return c,e}
	d:=json.NewDecoder(strings.NewReader(string(b)));d.DisallowUnknownFields()
	if e=d.Decode(&c);e!=nil{return c,e}
	if d.Decode(new(any))!=io.EOF{return c,errors.New("unexpected MCP config data")}
	c.base=base
	c.Endpoint="https://"+base.URL.Host+base.MCPPath()
	c.StateDir=filepath.Join(base.Private(),"mcp")
	return c,c.validate()
}
func (c Config) validate()error{
	u,e:=config.CanonicalHTTPS(c.RedirectURI)
	if e!=nil||!redirectPath.MatchString(u.Path){return errors.New("exact HTTPS callback URI required")}
	if !safeClient.MatchString(c.ClientID)||!files.Hex(c.ClientSecretHash,32){return errors.New("client ID and SHA256 hash of client secret required")}
	if c.Endpoint==""||c.StateDir==""||c.base.Root==""{return errors.New("missing configuration")}
	return nil
}
func digest(s string)string{return files.Digest(s)}
func (c Config) options()(mcp.Options,string,error){
	if e:=c.validate();e!=nil{return mcp.Options{},"",e}
	s,e:=store.Open(c.base.Root);if e!=nil{return mcp.Options{},"",e}
	parts:=[]any{c.Endpoint,c.ClientID,c.ClientSecretHash,c.RedirectURI,c.base.Root,c.base.BaseURL,c.AllowAppend}
	b,e:=json.Marshal(parts);if e!=nil{return mcp.Options{},"",e}
	return mcp.Options{Store:s,WebURL:c.base.BaseURL,AllowAppend:c.AllowAppend},digest(string(b)),nil
}
func(c Config)Issuer()string{return c.Endpoint+"/oauth"}
func(c Config)ResourceMetadataURL()string{return c.Endpoint+"/resource-metadata"}
func(c Config)AuthorizationMetadata()map[string]any{
	return map[string]any{"issuer":c.Issuer(),"authorization_endpoint":c.Endpoint+"/authorize","token_endpoint":c.Endpoint+"/token","revocation_endpoint":c.Endpoint+"/revoke",
	"response_types_supported":[]string{"code"},"response_modes_supported":[]string{"query"},"grant_types_supported":[]string{"authorization_code","refresh_token"},"token_endpoint_auth_methods_supported":[]string{"client_secret_basic","client_secret_post"},"revocation_endpoint_auth_methods_supported":[]string{"client_secret_basic","client_secret_post"},"code_challenge_methods_supported":[]string{"S256"},"scopes_supported":[]string{scope},"authorization_response_iss_parameter_supported":true}
}
func(c Config)ResourceMetadata()map[string]any{return map[string]any{"resource":c.Endpoint,"authorization_servers":[]string{c.Issuer()},"scopes_supported":[]string{scope},"bearer_methods_supported":[]string{"header"}}}
func(c Config)Metadata(which string)(map[string]any,error){
	switch which{case "authorization":return c.AuthorizationMetadata(),nil;case "resource":return c.ResourceMetadata(),nil};return nil,errors.New("invalid metadata type")
}
func(c Config) baseURL()*url.URL {u,_:=url.Parse(c.Endpoint);return u}
