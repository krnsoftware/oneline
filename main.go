package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cgi"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if os.Getenv("GATEWAY_INTERFACE") != "" {
		c, e := loadConfig(os.Getenv("ONELINE_CONFIG"), os.Getenv("DOCUMENT_ROOT"))
		if e != nil {
			log.Print("oneline configuration unavailable")
			_ = cgi.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				secureHeaders(w)
				http.Error(w, "oneline unavailable", 503)
			}))
			return
		}
		a := newApp(c)
		script := os.Getenv("SCRIPT_NAME")
		pathInfo := os.Getenv("PATH_INFO")
		_ = cgi.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Some Apache rewrites retain the original REQUEST_URI. Accept the two
			// exact well-known paths only when the configured MCP executable handles them.
			if script == c.mcpPath {
				switch r.URL.Path {
				case "/.well-known/oauth-authorization-server" + c.mcpPath + "/oauth":
					r.URL.Path = c.mcpPath + "/authorization-metadata"
				case "/.well-known/oauth-protected-resource" + c.mcpPath:
					r.URL.Path = c.mcpPath + "/resource-metadata"
				}
			}
			// A request may reach index.cgi via DirectoryIndex, but not use another
			// CGI name or arbitrary PATH_INFO to select a different endpoint.
			valid := script == c.indexPath && pathInfo == "" && (r.URL.Path == script || r.URL.Path == strings.TrimSuffix(script, "index.cgi")) ||
				script == c.postPath && pathInfo == "" && r.URL.Path == script ||
				script == c.mcpPath && (r.URL.Path == script || r.URL.Path == script+pathInfo || r.URL.Path == script+"/authorization-metadata" || r.URL.Path == script+"/resource-metadata")
			if !valid {
				secureHeaders(w)
				http.NotFound(w, r)
				return
			}
			a.ServeHTTP(w, r)
		}))
		return
	}
	configPath := flag.String("config", "", "absolute private oneline.json path")
	docRoot := flag.String("document-root", "", "absolute Apache DocumentRoot (existing)")
	initAuth := flag.Bool("init-password", false, "initialize or rotate browser password (two matching stdin lines; revokes old sessions)")
	user := flag.String("username", "", "browser login name")
	shortcut := flag.Bool("new-shortcut-token", false, "create/rotate append-only Shortcut token")
	secret := flag.Bool("new-client-secret", false, "generate OAuth client secret and digest")
	pass := flag.Bool("set-mcp-passphrase", false, "set/rotate separate OAuth passphrase (two matching stdin lines)")
	metadata := flag.String("metadata", "", "print public OAuth metadata (authorization or resource)")
	check := flag.Bool("check", false, "verify private config and memo storage")
	flag.Parse()
	n := 0
	for _, v := range []bool{*initAuth, *shortcut, *secret, *pass, *metadata != "", *check} {
		if v {
			n++
		}
	}
	if n != 1 || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *secret {
		value, e := oauthToken()
		if e != nil {
			log.Fatal("random generation failed")
		}
		fmt.Printf("client_secret: %s\nclient_secret_sha256: %s\n", value, digest(value))
		return
	}
	c, e := loadConfig(*configPath, *docRoot)
	if e != nil {
		log.Fatal(e)
	}
	a := newApp(c)
	if *check {
		var count int
		e = a.store.locked(false, func() error { return a.store.scan(func(Memo) bool { count++; return true }) })
		if e != nil {
			log.Fatal("storage read failed: ", e)
		}
		fmt.Printf("Private configuration and storage OK (%d records)\n", count)
		return
	}
	if *initAuth {
		pw, e := readPassphrase()
		if e != nil {
			log.Fatal(e)
		}
		data, e := makePassword(strings.TrimSpace(*user), pw)
		if e != nil {
			log.Fatal(e)
		}
		e = lock(filepath.Join(c.root, "private", "auth.lock"), true, func() error { return writeAtomic(filepath.Join(c.root, "private", "auth.conf"), data) })
		if e != nil {
			log.Fatal(e)
		}
		fmt.Println("Browser password set; previous sessions invalidated.")
		return
	}
	if *shortcut {
		token, e := randomHex(32)
		if e != nil {
			log.Fatal(e)
		}
		b := []byte("algorithm=sha256\ntoken_hash=" + digest(token) + "\ncreated_at=" + nowString() + "\n")
		if e = writeAtomic(filepath.Join(c.root, "private", "shortcut.conf"), b); e != nil {
			log.Fatal(e)
		}
		fmt.Println(token)
		return
	}
	if a.oauth == nil {
		log.Fatal("MCP not configured")
	}
	if *pass {
		pw, e := readPassphrase()
		if e != nil {
			log.Fatal(e)
		}
		b, e := makePassword("mcp", pw)
		if e != nil {
			log.Fatal(e)
		}
		e = lock(filepath.Join(a.oauth.dir(), "oauth.lock"), true, func() error {
			if e := writeAtomic(a.oauth.passPath(), b); e != nil {
				return e
			}
			e := os.Remove(filepath.Join(a.oauth.dir(), "state.json"))
			if os.IsNotExist(e) {
				return nil
			}
			return e
		})
		if e != nil {
			log.Fatal(e)
		}
		fmt.Println("MCP passphrase set; previous grants revoked.")
		return
	}
	if *metadata != "" {
		switch *metadata {
		case "authorization":
			printJSON(a.oauth.authorizationMetadata())
		case "resource":
			printJSON(a.oauth.resourceMetadata())
		default:
			log.Fatal("metadata must be authorization or resource")
		}
	}
}
func readPassphrase() (string, error) {
	b, e := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	if e != nil || len(b) > 8192 {
		return "", errors.New("invalid passphrase input")
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 2 || strings.TrimSuffix(lines[0], "\r") != strings.TrimSuffix(lines[1], "\r") {
		return "", errors.New("two matching passphrase lines required")
	}
	return strings.TrimSuffix(lines[0], "\r"), nil
}

func printJSON(v any) {
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		log.Fatal(err)
	}
}
