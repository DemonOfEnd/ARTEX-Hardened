package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthComponentsForSignedInCaller(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key, sandboxMode: "required"}
	t.Setenv("EGRESS_MODE", "permissive")
	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.health(w, r)
	var body struct {
		OK         bool           `json:"ok"`
		Components map[string]any `json:"components"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.OK || body.Components["database"] != "not_configured" || body.Components["sandbox"] != "required" ||
		body.Components["egress_guard"] != "off" || body.Components["isolation"] != "unknown" {
		t.Fatalf("components = %+v", body.Components)
	}

	t.Setenv("EGRESS_MODE", "enforce")
	w = httptest.NewRecorder()
	s.health(w, r)
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Components["egress_guard"] != "enforce" {
		t.Fatalf("egress component = %v", body.Components["egress_guard"])
	}

	// Unauthenticated caller still gets no component details.
	w = httptest.NewRecorder()
	s.health(w, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if got := strings.TrimSpace(w.Body.String()); got != `{"ok":true}` {
		t.Fatalf("unauthenticated body = %s", got)
	}
}
