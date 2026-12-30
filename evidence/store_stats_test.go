package evidence

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestCollectWithStatsReportsGraceThenRemoval(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	seedExchange(t, s, in.TaskID, "gc-stats", []byte("unique stats gc body"), false)
	f, err := s.Record(ctx, in, []db.TrafficRef{{TrafficID: "gc-stats"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.DeleteFinding(f.FindingID); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	first, err := s.CollectWithStats(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if first.MarkedUnreferenced == 0 || first.SnapshotsDeleted != 0 || first.FilesDeleted != 0 {
		t.Fatalf("first pass = %+v, want marked>0 and nothing deleted during grace", first)
	}
	second, err := s.CollectWithStats(ctx, now.Add(25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if second.SnapshotsDeleted == 0 || second.FilesDeleted == 0 {
		t.Fatalf("second pass = %+v, want snapshot and file removal after grace", second)
	}
}
