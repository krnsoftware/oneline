package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
)

// ServeHTTPMessage handles authenticated requests ONLY. The caller must verify
// the access token before invoking it. No session ID is needed for CGI.
func (s *Server) ServeHTTPMessage(w http.ResponseWriter, r *http.Request, scope string) {
	s.serveHTTPMessage(w, r, scope, false, "")
}

// ServeHTTPDiscovery permits only protocol setup and static tool descriptors.
// It never dispatches a tool invocation, even if a caller supplies routing
// headers, duplicated JSON keys, a notification, or an unknown method.
func (s *Server) ServeHTTPDiscovery(w http.ResponseWriter, r *http.Request, scope, challenge string) {
	s.serveHTTPMessage(w, r, scope, true, challenge)
}

func (s *Server) serveHTTPMessage(w http.ResponseWriter, r *http.Request, scope string, discoveryOnly bool, challenge string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method not allowed", 405)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "Unexpected query", 400)
		return
	}
	mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || mt != "application/json" {
		http.Error(w, "JSON required", 415)
		return
	}
	if r.ContentLength > MaxMessageBytes {
		http.Error(w, "Message too large", 413)
		return
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, MaxMessageBytes+1))
	if e != nil {
		http.Error(w, "Invalid body", 400)
		return
	}
	if len(b) > MaxMessageBytes {
		http.Error(w, "Message too large", 413)
		return
	}
	// The body alone determines which operation is dispatched. Reject routing
	// headers inconsistent with the body, and require modern routing metadata.
	req, parsed := asObject(bytes.TrimSpace(b))
	if parsed {
		p, _ := asObject(req["params"])
		meta, _ := asObject(p["_meta"])
		v, modern := asString(meta[metaPrefix+"protocolVersion"])
		method, _ := asString(req["method"])
		name, _ := asString(p["name"])
		hv, hm, hn := r.Header.Values("Mcp-Protocol-Version"), r.Header.Values("Mcp-Method"), r.Header.Values("Mcp-Name")
		// Legacy clients may omit metadata headers. For a modern request with
		// an ID they are required and must match the actual message.
		_, hasID := req["id"]
		bad := len(hv) > 1 || len(hm) > 1 || len(hn) > 1
		if len(hv) == 1 && (modern && hv[0] != v || !modern && !supportsLegacy(hv[0]) && hv[0] != "2025-03-26") {
			bad = true
		}
		if len(hm) == 1 && hm[0] != method {
			bad = true
		}
		if len(hn) == 1 {
			val := hn[0]
			if strings.HasPrefix(val, "=?base64?") && strings.HasSuffix(val, "?=") {
				decoded, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(val, "=?base64?"), "?="))
				if err != nil {
					bad = true
				}
				val = string(decoded)
			}
			if method != "tools/call" || val != name {
				bad = true
			}
		}
		if modern && hasID && (len(hv) != 1 || len(hm) != 1 || (method == "tools/call" && len(hn) != 1)) {
			bad = true
		}
		if bad {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(fail(nil, -32600, "Invalid or mismatched MCP HTTP headers", nil))
			return
		}
	}
	if discoveryOnly {
		// Decide solely from the same JSON object used by the dispatcher.
		// Never route an anonymous request according to untrusted headers.
		method, _ := asString(req["method"])
		version, _ := asString(req["jsonrpc"])
		if !parsed || !json.Valid(b) || version != "2.0" {
			httpChallenge(w, challenge)
			return
		}
		switch method {
		case "initialize", "server/discover", "notifications/initialized", "ping", "tools/list":
			// These handlers return only protocol metadata or tool schemas.
		case "tools/call":
			// ChatGPT mixed-auth discovery expects a tool-level challenge.
			// No call is executed; even a read-only tool requires OAuth.
			id, hasID := req["id"]
			if !hasID || !validID(id) {
				httpChallenge(w, challenge)
				return
			}
			p, _ := asObject(req["params"])
			meta, _ := asObject(p["_meta"])
			_, modern := meta[metaPrefix+"protocolVersion"]
			resp := success(id, object{"isError": true, "content": []object{{"type": "text", "text": "Authentication required. Connect oneline to continue."}}}, modern)
			result := resp["result"].(object)
			if !modern {
				result["_meta"] = object{}
			}
			result["_meta"].(object)["mcp/www_authenticate"] = []string{challenge + `, error="invalid_token", error_description="Authentication required"`}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		default:
			httpChallenge(w, challenge)
			return
		}
	}
	c := connection{s: s, ready: true, httpScope: scope}
	resp := c.handle(b)
	if resp == nil {
		w.WriteHeader(202)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// Deny unknown or malformed anonymous operations without dispatching them.
func httpChallenge(w http.ResponseWriter, challenge string) {
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(object{"error": "unauthorized"})
}
