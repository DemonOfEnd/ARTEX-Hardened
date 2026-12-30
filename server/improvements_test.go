package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParseAssetTypeFilter(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{"", "", true},
		{"all", "", true},
		{" ALL ", "", true},
		{"root_domain", "root_domain", true},
		{"Subdomain", "subdomain", true},
		{"endpoint", "endpoint", true},
		{"company", "", false},
		{"root domains", "", false},
	}
	for _, tc := range cases {
		got, ok := parseAssetTypeFilter(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseAssetTypeFilter(%q) = (%q,%v), want (%q,%v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseGCTTL(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int64
		ok   bool
	}{
		{"", defaultGCTTLSeconds, true},
		{"  ", defaultGCTTLSeconds, true},
		{"3600", 3600, true},
		{strconv.Itoa(maxGCTTLSeconds), maxGCTTLSeconds, true},
		{"0", 0, false},
		{"-1", 0, false},
		{"abc", 0, false},
		{strconv.Itoa(maxGCTTLSeconds + 1), 0, false},
	} {
		got, err := parseGCTTL(tc.raw)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("parseGCTTL(%q) = (%d,%v), want (%d, ok=%v)", tc.raw, got, err, tc.want, tc.ok)
		}
	}
}

func TestGCUnavailableWithoutDatabase(t *testing.T) {
	s := &Server{m: &Manager{}}
	rec := httptest.NewRecorder()
	s.gc(rec, httptest.NewRequest(http.MethodPost, "/api/gc", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestFindingDTOsUseCanonicalFindingID(t *testing.T) {
	withRow := &db.Node{ID: 7, Kind: db.KindFinding, CreatedAt: time.Unix(100, 0), Payload: []byte(`{"vulnclass":"xss","severity":"high"}`)}
	withoutRow := &db.Node{ID: 9, Kind: db.KindFinding, CreatedAt: time.Unix(101, 0), Payload: []byte(`{"vulnclass":"sqli","severity":"medium"}`)}
	meta := map[int64]db.FindingMeta{7: {ID: 42, Status: db.FindingConfirmed}}

	out := findingDTOsForOwner("3", "owner", []*db.Node{withRow, withoutRow}, meta, nil)
	if len(out) != 2 {
		t.Fatalf("got %d DTOs, want 2", len(out))
	}
	// A node with a standalone row exposes the row id as its canonical handle
	// while keeping the graph node id separately addressable.
	if out[0].ID != "42" || out[0].FindingID != "42" || out[0].NodeID != "7" {
		t.Errorf("standalone finding DTO = id:%q finding_id:%q node_id:%q, want 42/42/7", out[0].ID, out[0].FindingID, out[0].NodeID)
	}
	// A legacy node without a row keeps the node id as its only handle.
	if out[1].ID != "9" || out[1].FindingID != "" || out[1].NodeID != "9" {
		t.Errorf("legacy finding DTO = id:%q finding_id:%q node_id:%q, want 9/empty/9", out[1].ID, out[1].FindingID, out[1].NodeID)
	}
}

func TestFindingFromDBIncludesNodeID(t *testing.T) {
	taskID, nodeID := int64(3), int64(7)
	dto := findingFromDB(&db.DBFinding{ID: 42, TaskID: &taskID, NodeID: &nodeID, VulnClass: "xss", Severity: "high"}, nil)
	if dto.ID != "42" || dto.FindingID != "42" || dto.NodeID != "7" {
		t.Fatalf("DTO = id:%q finding_id:%q node_id:%q, want 42/42/7", dto.ID, dto.FindingID, dto.NodeID)
	}
}

func TestListAssetsTypeValidationAndAllTypes(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := &Server{m: m}

	rec := httptest.NewRecorder()
	s.listAssets(rec, httptest.NewRequest(http.MethodGet, "/api/assets?type=company", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid type status=%d body=%s", rec.Code, rec.Body.String())
	}

	var rootID, endpointID int64
	if err := m.pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, last_seen)
		VALUES ('root_domain', $1, $1, now() + interval '20 years') RETURNING id`, "api-all-types-root.example").Scan(&rootID); err != nil {
		t.Fatal(err)
	}
	defer m.pg.Exec(`DELETE FROM assets WHERE id=$1`, rootID)
	if err := m.pg.QueryRow(`INSERT INTO assets(type, url, domain, port, root_domain, last_seen)
		VALUES ('endpoint', $1, 'api-all-types-root.example', 443, 'api-all-types-root.example', now() + interval '20 years') RETURNING id`, "https://api-all-types-root.example/all").Scan(&endpointID); err != nil {
		t.Fatal(err)
	}
	defer m.pg.Exec(`DELETE FROM assets WHERE id=$1`, endpointID)

	// Missing type means all types, not the old hidden root_domain filter.
	rec = httptest.NewRecorder()
	s.listAssets(rec, httptest.NewRequest(http.MethodGet, "/api/assets?limit=2", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("all-types status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Total  int         `json:"total"`
		Assets []*db.Asset `json:"assets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var wantTotal int
	if err := m.pg.QueryRow(`SELECT count(*) FROM assets`).Scan(&wantTotal); err != nil {
		t.Fatal(err)
	}
	if resp.Total != wantTotal {
		t.Fatalf("total=%d, want %d (all types)", resp.Total, wantTotal)
	}
	seen := map[int64]bool{}
	for _, a := range resp.Assets {
		seen[a.ID] = true
	}
	if !seen[rootID] || !seen[endpointID] {
		t.Fatalf("assets=%+v, want both root_domain %d and endpoint %d", resp.Assets, rootID, endpointID)
	}

	// Explicit "all" is the same as the empty filter.
	rec = httptest.NewRecorder()
	s.listAssets(rec, httptest.NewRequest(http.MethodGet, "/api/assets?type=all&limit=2", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("type=all status=%d body=%s", rec.Code, rec.Body.String())
	}
}
