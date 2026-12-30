package agent

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// AttemptDigest is a bounded, deterministic anti-repeat view of the planner's
// recent finished intents. It groups finished work by normalized direction
// (normalizeDirection), records how many attempts produced no new graph yield,
// and names the repeated directions the planner should not dispatch again
// without new evidence.
//
// This complements detectStagnation and detectInfoGainStagnation: those emit
// warnings when a direction has already stalled, while the digest is shown on
// every planning round as a compact "what has already been tried" ledger and is
// intended to prevent the repetition in the first place.
type AttemptDigest struct {
	RecentAttempts int                  `json:"recent_attempts"`
	WithYield      int                  `json:"with_yield"`
	WithoutYield   int                  `json:"without_yield"`
	Repeated       []AttemptDigestEntry `json:"repeated,omitempty"`
	Instruction    string               `json:"instruction,omitempty"`
}

// AttemptDigestEntry is one normalized direction with its bounded attempt
// history. Direction is the newest summary for the direction, never an
// unbounded concatenation of worker text.
type AttemptDigestEntry struct {
	Direction  string         `json:"direction"`
	Attempts   int            `json:"attempts"`
	States     map[string]int `json:"states,omitempty"`
	Yields     int            `json:"yields"`
	FirstID    int64          `json:"first_id"`
	LastID     int64          `json:"last_id"`
	NoProgress bool           `json:"no_progress,omitempty"`
}

const (
	attemptDigestMaxRepeated = 5
	attemptDigestMaxText     = 180
)

// buildAttemptDigest groups done intents by normalized summary. done may be in
// any order; the function sorts by id internally so callers get deterministic
// output. yieldsOf maps an intent id to the facts/findings it produced (the
// exploration edge yieldsOf in graphOverviewDataFor).
//
// A direction is marked NoProgress when it was attempted at least twice and
// none of those attempts yielded any graph node. Repeated entries are ordered
// by attempts descending, then most recent attempt descending, and capped at
// max entries (pass <= 0 for the default).
func buildAttemptDigest(done []*db.Node, yieldsOf map[int64][]int64, maxRepeated int) *AttemptDigest {
	if maxRepeated <= 0 {
		maxRepeated = attemptDigestMaxRepeated
	}
	type accum struct {
		entry   AttemptDigestEntry
		summary string
	}
	byFP := map[string]*accum{}
	order := make([]string, 0)
	digest := &AttemptDigest{}
	for _, n := range done {
		if n == nil {
			continue
		}
		var payload map[string]any
		_ = json.Unmarshal(n.Payload, &payload)
		summary, _ := payload["summary"].(string)
		summary = strings.TrimSpace(summary)
		if summary == "" {
			continue
		}
		fp := normalizeDirection(summary)
		if fp == "" {
			continue
		}
		digest.RecentAttempts++
		yieldCount := len(yieldsOf[n.ID])
		if yieldCount > 0 {
			digest.WithYield++
		} else {
			digest.WithoutYield++
		}
		a := byFP[fp]
		if a == nil {
			a = &accum{entry: AttemptDigestEntry{Direction: summary, FirstID: n.ID, LastID: n.ID, States: map[string]int{}}}
			byFP[fp] = a
			order = append(order, fp)
		}
		a.entry.Attempts++
		a.entry.Yields += yieldCount
		if state := strings.TrimSpace(n.State); state != "" {
			a.entry.States[state]++
		}
		if n.ID < a.entry.FirstID {
			a.entry.FirstID = n.ID
		}
		if n.ID >= a.entry.LastID {
			a.entry.LastID = n.ID
			a.summary = summary
		}
	}
	var repeated []AttemptDigestEntry
	for _, fp := range order {
		a := byFP[fp]
		if a.entry.Attempts < 2 {
			continue
		}
		e := a.entry
		e.Direction = plannerTruncateRedacted(a.summary, attemptDigestMaxText)
		e.NoProgress = a.entry.Yields == 0
		repeated = append(repeated, e)
	}
	sort.SliceStable(repeated, func(i, j int) bool {
		if repeated[i].Attempts != repeated[j].Attempts {
			return repeated[i].Attempts > repeated[j].Attempts
		}
		if repeated[i].LastID != repeated[j].LastID {
			return repeated[i].LastID > repeated[j].LastID
		}
		return repeated[i].Direction < repeated[j].Direction
	})
	if len(repeated) > maxRepeated {
		repeated = repeated[:maxRepeated]
	}
	if len(repeated) > 0 {
		digest.Repeated = repeated
		noProgress := 0
		for _, e := range repeated {
			if e.NoProgress {
				noProgress++
			}
		}
		if noProgress > 0 {
			digest.Instruction = "Do not dispatch these repeated no-yield directions again as written; pivot to a distinct untested surface, actor, or vulnerability class, or cite concrete new evidence (a new fact, finding, or changed target state) that reopens one."
		} else {
			digest.Instruction = "These directions have already been attempted; prefer an untested surface or a genuinely different hypothesis unless new evidence justifies another attempt."
		}
	}
	if digest.RecentAttempts == 0 {
		return nil
	}
	return digest
}
