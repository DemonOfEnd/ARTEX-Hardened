package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func findingNode(id int64, status string) *db.Node {
	return &db.Node{ID: id, Payload: []byte(`{"name":"SQLi","severity":"high","summary":"SQL injection in login","status":"` + status + `"}`)}
}

func TestAssessReadinessReady(t *testing.T) {
	in := Input{
		Findings: []*db.Node{findingNode(1, "")},
		Quality: map[int64]db.FindingQuality{1: {
			FindingMeta: db.FindingMeta{ID: 11, TrafficCount: 2}, VerificationStatus: db.VerificationVerified, EvidenceVersion: 1, ReportEvidenceVersion: 1,
		}},
	}
	r := AssessReadiness(in)
	if r.State != ReadinessReady || len(r.Reasons) != 0 || r.Verified != 1 {
		t.Fatalf("readiness = %+v", r)
	}
	md := Markdown(in)
	if !strings.Contains(md, "**Report readiness**: ready") {
		t.Fatalf("missing readiness in report:\n%s", md)
	}
}

func TestAssessReadinessHonestGapsNeedReview(t *testing.T) {
	in := Input{
		Findings: []*db.Node{findingNode(1, ""), findingNode(2, "")},
		Quality: map[int64]db.FindingQuality{
			1: {FindingMeta: db.FindingMeta{ID: 1, TrafficCount: 1}, VerificationStatus: db.VerificationVerified, EvidenceVersion: 2, ReportEvidenceVersion: 1, Report: "body"},
			2: {FindingMeta: db.FindingMeta{ID: 2, TrafficCount: 0}, VerificationStatus: db.VerificationUnverified},
		},
		Coverage: &db.CoverageLedger{Gaps: []db.CoverageGap{{Kind: "missing_evidence", Surface: "/x", RiskArea: "sqli"}}},
		Residual: &db.CoverageResidual{Cells: []db.ResidualCell{{Disposition: db.DispositionUntestedAtFinish}}},
	}
	r := AssessReadiness(in)
	if r.State != ReadinessNeedsReview {
		t.Fatalf("state = %s, %+v", r.State, r)
	}
	if r.Unverified != 1 || r.ZeroTraffic != 1 || r.StaleReports != 1 || r.OpenCoverageGaps != 1 || r.OpenUntestedCells != 1 {
		t.Fatalf("counts = %+v", r)
	}
	joined := strings.Join(r.Reasons, "|")
	for _, want := range []string{"not verified", "no bound traffic", "predate their evidence", "coverage gap", "not tested"} {
		if !strings.Contains(joined, want) {
			t.Errorf("reasons %q missing %q", joined, want)
		}
	}
}

func TestAssessReadinessStructuralFailures(t *testing.T) {
	// nil quality map = lookup failure
	r := AssessReadiness(Input{Findings: []*db.Node{findingNode(1, "")}, Quality: nil})
	if r.State != ReadinessNotReady || r.LookupFailed != 1 {
		t.Fatalf("nil quality = %+v", r)
	}
	// empty non-nil map = no standalone record
	r = AssessReadiness(Input{Findings: []*db.Node{findingNode(1, "")}, Quality: map[int64]db.FindingQuality{}})
	if r.State != ReadinessNotReady || r.NoRecord != 1 {
		t.Fatalf("missing record = %+v", r)
	}
}

func TestAssessReadinessIgnoresTriagedFindings(t *testing.T) {
	in := Input{
		Findings: []*db.Node{findingNode(1, db.FindingFalsePositive)},
		Quality:  nil,
	}
	r := AssessReadiness(in)
	if r.State != ReadinessReady || r.Findings != 0 {
		t.Fatalf("triaged readiness = %+v", r)
	}
}
