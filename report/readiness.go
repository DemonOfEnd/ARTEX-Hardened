package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Readiness states of a deliverable. They are deliberately advisory: an honest
// report with gaps is still produced, but its header says how far it can be
// trusted as a grounded deliverable.
const (
	ReadinessReady       = "ready"
	ReadinessNeedsReview = "needs_review"
	ReadinessNotReady    = "not_ready"
)

// ReportReadiness is the deterministic grounded-report gate over the same
// findings and coverage that Markdown renders. It classifies a deliverable and
// lists the concrete reasons why it is not ready, without mutating or dropping
// any finding.
type ReportReadiness struct {
	State             string   `json:"state"`
	Reasons           []string `json:"reasons,omitempty"`
	Findings          int      `json:"findings"`
	Verified          int      `json:"verified"`
	Unverified        int      `json:"unverified"`
	NoRecord          int      `json:"no_record"`
	LookupFailed      int      `json:"lookup_failed"`
	ZeroTraffic       int      `json:"zero_traffic"`
	StaleReports      int      `json:"stale_reports"`
	OpenCoverageGaps  int      `json:"open_coverage_gaps"`
	OpenUntestedCells int      `json:"open_untested_cells"`
}

// AssessReadiness evaluates the grounded-report gate for in. It mirrors
// Markdown's triage filter: a finding triaged as false positive, duplicate or
// ignored is not counted.
//
// hard failures (not_ready) are structural: a failed quality lookup or a
// finding without a standalone record means proof strength cannot be assessed.
// Everything else (unverified claims, no bound traffic, a stale detailed
// report, incomplete coverage or untested cells) is needs_review, because the
// report still states those gaps honestly. With no reasons the report is ready.
func AssessReadiness(in Input) ReportReadiness {
	r := ReportReadiness{State: ReadinessReady}
	seenStale := 0
	addReason := func(format string, args ...any) {
		r.Reasons = append(r.Reasons, fmt.Sprintf(format, args...))
	}
	for _, n := range in.Findings {
		if n == nil {
			continue
		}
		v := parseFinding(n)
		if row, ok := in.Quality[n.ID]; ok && strings.TrimSpace(row.Status) != "" {
			v.Status = row.Status
		}
		if db.FindingStatusInvalidatesGoal(v.Status) {
			continue
		}
		r.Findings++
		q := qualityFromRows(n.ID, in.Quality)
		switch {
		case q.Unavailable:
			r.LookupFailed++
		case q.Missing:
			r.NoRecord++
		default:
			switch q.Verification {
			case db.VerificationVerified:
				r.Verified++
			default:
				r.Unverified++
			}
			if q.TrafficCount <= 0 {
				r.ZeroTraffic++
			}
			if q.ReportStale() {
				seenStale++
			}
		}
	}
	r.StaleReports = seenStale
	if in.Coverage != nil {
		r.OpenCoverageGaps = len(in.Coverage.Gaps)
		if c := in.Coverage.Completeness; c != nil && !c.Complete {
			addReason("coverage is incomplete (%s)", c.State)
		}
		if r.OpenCoverageGaps > 0 {
			addReason("%d coverage gap(s) remain open", r.OpenCoverageGaps)
		}
	}
	if in.Residual != nil {
		r.OpenUntestedCells = len(in.Residual.Cells)
		if r.OpenUntestedCells > 0 {
			addReason("%d surface cell(s) were not tested or are blocked", r.OpenUntestedCells)
		}
	}

	hard := false
	if r.LookupFailed > 0 {
		hard = true
		addReason("quality lookup failed for %d finding(s); proof strength is unavailable", r.LookupFailed)
	}
	if r.NoRecord > 0 {
		hard = true
		addReason("%d finding(s) have no standalone finding record", r.NoRecord)
	}
	if r.Unverified > 0 {
		addReason("%d of %d finding(s) are not verified", r.Unverified, r.Findings)
	}
	if r.ZeroTraffic > 0 {
		addReason("%d finding(s) have no bound traffic evidence", r.ZeroTraffic)
	}
	if r.StaleReports > 0 {
		addReason("%d detailed report(s) predate their evidence", r.StaleReports)
	}

	switch {
	case hard:
		r.State = ReadinessNotReady
	case len(r.Reasons) > 0:
		r.State = ReadinessNeedsReview
	default:
		r.State = ReadinessReady
	}
	return r
}

// readinessMarkdown renders the gate as one summary bullet plus its reasons.
func readinessMarkdown(r ReportReadiness) string {
	var b strings.Builder
	fmt.Fprintf(&b, "- **Report readiness**: %s", r.State)
	if len(r.Reasons) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(r.Reasons, "; "))
	}
	b.WriteString("\n")
	return b.String()
}
