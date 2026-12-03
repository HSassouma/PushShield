package policy

import (
	"strings"
	"testing"

	"github.com/pushshield/pushshield/internal/report"
)

func finding(sev, conf string, suppressed bool) report.Finding {
	return report.Finding{Severity: sev, Confidence: conf, Suppressed: suppressed}
}

func TestDefaultPolicyBlocksHighAtMediumConfidence(t *testing.T) {
	p := Policy{BlockSeverities: []string{"critical", "high"}, MinConfidence: "medium", FailClosed: true}
	blocked, reason, sum := p.Evaluate([]report.Finding{finding("high", "medium", false)}, false, false)
	if !blocked {
		t.Fatal("high/medium finding must block")
	}
	if reason == nil || *reason != "high findings present" {
		t.Fatalf("unexpected reason: %v", reason)
	}
	if sum.Blocking != 1 || sum.Total != 1 || sum.High != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestLowConfidenceDoesNotBlock(t *testing.T) {
	p := Policy{BlockSeverities: []string{"critical", "high"}, MinConfidence: "medium"}
	blocked, _, sum := p.Evaluate([]report.Finding{finding("critical", "low", false)}, false, false)
	if blocked {
		t.Fatal("finding below the confidence floor must not block")
	}
	if sum.Blocking != 0 || sum.Critical != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestSuppressedFindingNeverBlocks(t *testing.T) {
	p := Policy{BlockSeverities: []string{"critical", "high"}, MinConfidence: "low"}
	blocked, _, sum := p.Evaluate([]report.Finding{finding("critical", "certain", true)}, false, false)
	if blocked {
		t.Fatal("suppressed finding must not block")
	}
	if sum.Total != 1 || sum.Blocking != 0 {
		t.Fatalf("suppressed finding must still be counted: %+v", sum)
	}
}

func TestSeverityNotInBlockListDoesNotBlock(t *testing.T) {
	p := Policy{BlockSeverities: []string{"critical"}, MinConfidence: "low"}
	blocked, _, _ := p.Evaluate([]report.Finding{finding("high", "certain", false)}, false, false)
	if blocked {
		t.Fatal("high must not block when only critical is listed")
	}
}

func TestIncompleteFailClosedBlocks(t *testing.T) {
	p := Policy{BlockSeverities: []string{"critical"}, MinConfidence: "medium", FailClosed: true}
	blocked, reason, _ := p.Evaluate(nil, true, false)
	if !blocked {
		t.Fatal("incomplete scan must block under fail-closed")
	}
	if reason == nil || *reason != "scan incomplete under fail-closed policy" {
		t.Fatalf("unexpected reason: %v", reason)
	}
}

func TestIncompleteOpenPolicyAllows(t *testing.T) {
	p := Policy{BlockSeverities: []string{"critical"}, MinConfidence: "medium", FailClosed: false}
	blocked, _, _ := p.Evaluate(nil, true, false)
	if blocked {
		t.Fatal("incomplete scan must not block when fail-closed is off")
	}
}

func TestUnscannedContentBlocksUnderStrictLargeFiles(t *testing.T) {
	p := Policy{BlockSeverities: []string{"critical"}, MinConfidence: "medium", FailClosed: true, StrictLargeFiles: true}
	blocked, reason, _ := p.Evaluate(nil, false, true)
	if !blocked {
		t.Fatal("skipped content must block under strictLargeFiles")
	}
	// The reason must name the policy that blocked, without claiming the skip
	// was a size limit (unreadable credential containers are also skipped).
	if reason == nil || !strings.Contains(*reason, "skipped") || !strings.Contains(*reason, "strictLargeFiles") {
		t.Fatalf("unexpected reason: %v", reason)
	}
}

func TestUnscannedContentAllowedOnlyWithExplicitOptOut(t *testing.T) {
	p := Policy{BlockSeverities: []string{"critical"}, MinConfidence: "medium", FailClosed: true, StrictLargeFiles: false}
	blocked, _, _ := p.Evaluate(nil, false, true)
	if blocked {
		t.Fatal("strictLargeFiles=false is the documented opt-out and must allow")
	}
}

func TestFailClosedOptOutDoesNotWaiveSizeLimitBlock(t *testing.T) {
	// The two relaxations are independent: turning off fail-closed must not
	// silently permit unscanned content.
	p := Policy{BlockSeverities: []string{"critical"}, MinConfidence: "medium", FailClosed: false, StrictLargeFiles: true}
	blocked, _, _ := p.Evaluate(nil, true, true)
	if !blocked {
		t.Fatal("size-limit skip must still block when only fail-closed is relaxed")
	}
}

func TestBlockReasonUsesHighestBlockingSeverity(t *testing.T) {
	p := Policy{BlockSeverities: []string{"critical", "high"}, MinConfidence: "low"}
	blocked, reason, _ := p.Evaluate([]report.Finding{
		finding("high", "certain", false),
		finding("critical", "certain", false),
	}, false, false)
	if !blocked || reason == nil || *reason != "critical findings present" {
		t.Fatalf("expected critical reason, got %v", reason)
	}
}
