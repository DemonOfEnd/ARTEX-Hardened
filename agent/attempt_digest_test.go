package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func intentNode(id int64, summary, state string) *db.Node {
	return &db.Node{ID: id, State: state, Payload: []byte(`{"summary":"` + summary + `"}`)}
}

func TestBuildAttemptDigestGroupsRepeatedNoYield(t *testing.T) {
	done := []*db.Node{
		intentNode(3, "Test login SQL injection on /login", "done"),
		intentNode(2, "test login SQL injection on /login", "done"),
		intentNode(1, "Enumerate admin API endpoints on /api", "done"),
	}
	yields := map[int64][]int64{1: {10}}
	d := buildAttemptDigest(done, yields, 0)
	if d == nil {
		t.Fatal("digest nil")
	}
	if d.RecentAttempts != 3 || d.WithYield != 1 || d.WithoutYield != 2 {
		t.Fatalf("counts = %+v", d)
	}
	if len(d.Repeated) != 1 {
		t.Fatalf("repeated = %+v", d.Repeated)
	}
	e := d.Repeated[0]
	if e.Attempts != 2 || !e.NoProgress || e.FirstID != 2 || e.LastID != 3 {
		t.Fatalf("entry = %+v", e)
	}
	if e.Direction != "Test login SQL injection on /login" {
		t.Fatalf("direction = %q", e.Direction)
	}
	if d.Instruction == "" {
		t.Fatal("missing instruction")
	}
}

func TestBuildAttemptDigestYieldedRepeatNotNoProgress(t *testing.T) {
	done := []*db.Node{
		intentNode(2, "Check IDOR on /orders", "done"),
		intentNode(1, "Check IDOR on /orders", "done"),
	}
	yields := map[int64][]int64{2: {99}}
	d := buildAttemptDigest(done, yields, 0)
	if d == nil || len(d.Repeated) != 1 || d.Repeated[0].NoProgress {
		t.Fatalf("digest = %+v", d)
	}
}

func TestBuildAttemptDigestCapAndEmpty(t *testing.T) {
	if d := buildAttemptDigest(nil, nil, 0); d != nil {
		t.Fatalf("empty digest = %+v", d)
	}
	var done []*db.Node
	for i := int64(1); i <= 8; i++ {
		done = append(done, intentNode(i, "Dir "+string(rune('a'+i%3)), "done"), intentNode(i+100, "Dir "+string(rune('a'+i%3)), "done"))
	}
	d := buildAttemptDigest(done, nil, 2)
	if d == nil || len(d.Repeated) != 2 {
		t.Fatalf("capped digest = %+v", d)
	}
	if strings.Contains(d.Repeated[0].Direction, "\n") {
		t.Fatalf("direction not bounded: %q", d.Repeated[0].Direction)
	}
}
