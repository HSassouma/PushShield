// Package policy decides whether a scan blocks. It is the only place a
// blocking decision is made.
package policy

import (
	"fmt"
	"strings"

	"github.com/pushshield/pushshield/internal/report"
	"github.com/pushshield/pushshield/internal/rules"
)

// Policy is the effective blocking policy.
type Policy struct {
	BlockSeverities  []string
	MinConfidence    string
	FailClosed       bool
	StrictLargeFiles bool
}

// Evaluate returns the blocking decision, its reason, and the summary.
//
// A finding blocks when it is not suppressed, its severity is listed in
// BlockSeverities, and its confidence meets MinConfidence. An incomplete scan
// blocks when FailClosed is true. Content skipped during extraction (an
// oversized line or file, or an unreadable credential container) blocks when
// StrictLargeFiles is true (the default). The skip check is independent of
// FailClosed so opting out of one does not silently waive the other.
func (p Policy) Evaluate(findings []report.Finding, incomplete, unscanned bool) (bool, *string, report.Summary) {
	var sum report.Summary
	blockSet := map[string]bool{}
	for _, s := range p.BlockSeverities {
		blockSet[strings.ToLower(s)] = true
	}
	minConf := rules.ConfidenceRank(p.MinConfidence)
	highest := -1

	for i := range findings {
		f := &findings[i]
		switch strings.ToLower(f.Severity) {
		case rules.SevCritical:
			sum.Critical++
		case rules.SevHigh:
			sum.High++
		case rules.SevMedium:
			sum.Medium++
		default:
			sum.Low++
		}
		sum.Total++
		if f.Suppressed {
			continue
		}
		if !blockSet[strings.ToLower(f.Severity)] {
			continue
		}
		if rules.ConfidenceRank(f.Confidence) < minConf {
			continue
		}
		sum.Blocking++
		if r := rules.SeverityRank(f.Severity); r > highest {
			highest = r
		}
	}

	var reason string
	blocked := sum.Blocking > 0
	if blocked {
		reason = fmt.Sprintf("%s findings present", rules.SeverityName(highest))
	}
	if !blocked && incomplete && p.FailClosed {
		blocked = true
		reason = "scan incomplete under fail-closed policy"
	}
	if !blocked && unscanned && p.StrictLargeFiles {
		blocked = true
		reason = "content skipped during extraction under strictLargeFiles"
	}
	if blocked && reason == "" {
		reason = "blocking findings present"
	}
	if !blocked {
		return false, nil, sum
	}
	return true, &reason, sum
}
