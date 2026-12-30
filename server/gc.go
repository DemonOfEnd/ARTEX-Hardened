package server

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultGCTTLSeconds = 86400
	maxGCTTLSeconds     = 10 * 365 * 24 * 60 * 60 // ten years
)

// parseGCTTL validates the optional ttl query parameter in seconds. An absent
// or blank value uses the 24-hour default; anything else must be a positive
// integer within the supported range.
func parseGCTTL(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultGCTTLSeconds, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 || v > maxGCTTLSeconds {
		return 0, strconv.ErrRange
	}
	return v, nil
}

// gc runs an operator-triggered cleanup on demand:
//   - recorded traffic exchanges older than ttl seconds (default 24h) are
//     deleted; evidence bound to a finding lives in its own store and survives;
//   - the evidence store runs its normal sweep, which removes unbound
//     snapshots and orphaned body files after its 24-hour grace period.
//
// The response reports every counter so callers can tell a real sweep from a
// no-op. This is the same retention machinery the hourly background sweeps use.
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	ttl, err := parseGCTTL(r.URL.Query().Get("ttl"))
	if err != nil {
		writeErr(w, 400, "ttl must be a positive number of seconds no greater than "+strconv.Itoa(maxGCTTLSeconds))
		return
	}
	now := time.Now()
	var trafficDeleted int64
	if tr := s.m.Traffic(); tr != nil {
		n, err := tr.DeleteOlderThan(now.Add(-time.Duration(ttl) * time.Second).Unix())
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		trafficDeleted = n
	}
	evidenceResult, err := s.evidenceStore().CollectWithStats(r.Context(), now)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	removed := trafficDeleted + evidenceResult.SnapshotsDeleted + evidenceResult.FilesDeleted
	if removed > 0 {
		slog.Info("[gc] cleanup complete",
			"traffic_deleted", trafficDeleted,
			"evidence_snapshots_deleted", evidenceResult.SnapshotsDeleted,
			"evidence_files_deleted", evidenceResult.FilesDeleted,
			"ttl_seconds", ttl)
	}
	writeJSON(w, 200, map[string]any{
		"removed":                      removed,
		"traffic_deleted":              trafficDeleted,
		"evidence_marked_unreferenced": evidenceResult.MarkedUnreferenced,
		"evidence_snapshots_deleted":   evidenceResult.SnapshotsDeleted,
		"evidence_files_deleted":       evidenceResult.FilesDeleted,
		"ttl_seconds":                  ttl,
	})
}
