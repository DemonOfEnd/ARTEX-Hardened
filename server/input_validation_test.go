package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A partial tool-config update must not silently turn interception off for every
// tool. Only an explicit [] is allowed to disable all tools.
func TestInterceptSetToolConfigRequiresEnabledTools(t *testing.T) {
	s := &Server{m: &Manager{}}
	for _, body := range []string{`{}`, `{"enabled_tools":null}`} {
		req := httptest.NewRequest(http.MethodPut, "/api/intercept/tool-config", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.interceptSetToolConfig(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %s: status=%d body=%s, want 400", body, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "enabled_tools is required") {
			t.Fatalf("body %s: response %s does not name the missing field", body, rec.Body.String())
		}
	}
}

// An empty object is not a valid asset insert request; it should be rejected
// before touching the database instead of answering 200 with null results.
func TestInsertAssetsRequiresAssetsField(t *testing.T) {
	s := &Server{m: &Manager{}}
	for _, body := range []string{`{}`, `{"assets":null}`} {
		req := httptest.NewRequest(http.MethodPost, "/api/assets", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.insertAssets(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %s: status=%d body=%s, want 400", body, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "assets is required") {
			t.Fatalf("body %s: response %s does not name the missing field", body, rec.Body.String())
		}
	}
}
