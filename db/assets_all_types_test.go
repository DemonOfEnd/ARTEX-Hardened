package db

import "testing"

func TestValidAssetType(t *testing.T) {
	for _, typ := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		if !ValidAssetType(typ) {
			t.Errorf("ValidAssetType(%q) = false", typ)
		}
	}
	for _, typ := range []string{"", "all", "company", "ROOT_DOMAIN", "root domain"} {
		if ValidAssetType(typ) {
			t.Errorf("ValidAssetType(%q) = true", typ)
		}
	}
}

func TestQueryAndCountByTypeEmptyMeansAllTypes(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	// Newest rows so the unfiltered query cannot be crowded out by other tests' data.
	var rootID, endpointID int64
	if err := d.QueryRow(`INSERT INTO assets(type, domain, root_domain, last_seen)
		VALUES ('root_domain', $1, $1, now() + interval '20 years') RETURNING id`, "all-types-root.example").Scan(&rootID); err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, rootID)
	if err := d.QueryRow(`INSERT INTO assets(type, url, domain, port, root_domain, last_seen)
		VALUES ('endpoint', $1, 'all-types-root.example', 443, 'all-types-root.example', now() + interval '20 years') RETURNING id`, "https://all-types-root.example/all-types-endpoint").Scan(&endpointID); err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, endpointID)

	var wantTotal int
	if err := d.QueryRow(`SELECT count(*) FROM assets`).Scan(&wantTotal); err != nil {
		t.Fatal(err)
	}
	gotTotal, err := av2.CountByType("")
	if err != nil {
		t.Fatal(err)
	}
	if gotTotal != wantTotal {
		t.Fatalf("CountByType(\"\") = %d, want %d (all asset types)", gotTotal, wantTotal)
	}

	items, err := av2.QueryByType("", 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, item := range items {
		seen[item.ID] = true
	}
	if !seen[rootID] || !seen[endpointID] {
		t.Fatalf("QueryByType(\"\") newest two = %+v, want both root_domain %d and endpoint %d", items, rootID, endpointID)
	}
}
