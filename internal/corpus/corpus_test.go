// Package corpus measures detection accuracy against the labeled corpus in
// testdata/corpus/cases.json.
//
// The harness feeds each case through the real parser + scanner pipeline (the
// same code the CLI and hook use) as a synthetic one-commit diff, so parser,
// pattern rules, entropy, context analysis and suppression all participate.
package corpus

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/pushshield/pushshield/internal/allowlist"
	"github.com/pushshield/pushshield/internal/config"
	"github.com/pushshield/pushshield/internal/policy"
	"github.com/pushshield/pushshield/internal/report"
	"github.com/pushshield/pushshield/internal/rules"
	"github.com/pushshield/pushshield/internal/scanner"
)

type testCase struct {
	ID       string   `json:"id"`
	File     string   `json:"file"`
	Kind     string   `json:"kind"`
	Category string   `json:"category"`
	Rules    []string `json:"rules"`
	Text     string   `json:"text"`
	Notes    string   `json:"notes"`
}

type corpusFile struct {
	Cases []testCase `json:"cases"`
}

func loadCorpus(t *testing.T) []testCase {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "corpus", "cases.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read corpus: %v", err)
	}
	var cf corpusFile
	if err := json.Unmarshal(data, &cf); err != nil {
		t.Fatalf("parse corpus: %v", err)
	}
	if len(cf.Cases) == 0 {
		t.Fatal("corpus is empty")
	}
	seen := map[string]bool{}
	for i, c := range cf.Cases {
		if c.ID == "" || seen[c.ID] {
			t.Fatalf("case %d: missing or duplicate id %q", i, c.ID)
		}
		seen[c.ID] = true
		if c.File == "" || c.Text == "" {
			t.Fatalf("case %s: file and text are required", c.ID)
		}
		switch c.Kind {
		case "positive":
			if len(c.Rules) == 0 {
				t.Fatalf("case %s: positive case needs at least one expected rule", c.ID)
			}
		case "negative":
			if len(c.Rules) != 0 {
				t.Fatalf("case %s: negative case must not list rules", c.ID)
			}
		default:
			t.Fatalf("case %s: unknown kind %q", c.ID, c.Kind)
		}
	}
	return cf.Cases
}

// syntheticDiff renders one case as a single-commit `git log -p` record.
func syntheticDiff(idx int, c testCase) string {
	lines := strings.Split(c.Text, "\n")
	var b strings.Builder
	fmt.Fprintf(&b, "\x1e%040x\x1f1700000000\n", idx+1)
	fmt.Fprintf(&b, "diff --git a/%s b/%s\n", c.File, c.File)
	fmt.Fprintf(&b, "--- /dev/null\n+++ b/%s\n", c.File)
	fmt.Fprintf(&b, "@@ -0,0 +1,%d @@\n", len(lines))
	for _, l := range lines {
		b.WriteString("+")
		b.WriteString(l)
		b.WriteString("\n")
	}
	return b.String()
}

func runCase(t *testing.T, cfg *config.Effective, reg *rules.Registry, allow *allowlist.Set, idx int, c testCase) []report.Finding {
	t.Helper()
	res, err := scanner.Run(strings.NewReader(syntheticDiff(idx, c)), scanner.Options{
		Cfg:      cfg,
		Registry: reg,
		Allow:    allow,
	})
	if err != nil {
		t.Fatalf("case %s: %v", c.ID, err)
	}
	var out []report.Finding
	for _, f := range res.Findings {
		if !f.Suppressed {
			out = append(out, f)
		}
	}
	return out
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b) * 100
}

func TestDetectionAccuracy(t *testing.T) {
	cases := loadCorpus(t)
	cfg := config.Defaults()
	reg, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	allow := allowlist.New()
	pol := policy.Policy{
		BlockSeverities:  cfg.BlockSeverities,
		MinConfidence:    cfg.MinConfidence,
		FailClosed:       cfg.FailClosed,
		StrictLargeFiles: cfg.StrictLargeFiles,
	}

	// Every shipped rule must be represented by at least one positive case.
	covered := map[string]bool{}
	for _, c := range cases {
		for _, r := range c.Rules {
			covered[r] = true
		}
	}
	var uncovered []string
	for _, r := range reg.All() {
		if !covered[r.ID] {
			uncovered = append(uncovered, r.ID)
		}
	}
	if len(uncovered) > 0 {
		sort.Strings(uncovered)
		t.Fatalf("rules with no positive corpus case: %v", uncovered)
	}

	var positives, negatives int
	var tp, fn, fp, tn int
	var blockTP, blockFN, blockFP int
	type byCategory struct{ pos, tp int }
	cats := map[string]*byCategory{}
	ruleTP, rulePos := map[string]int{}, map[string]int{}
	var missed, falsePositives []string

	for i, c := range cases {
		findings := runCase(t, &cfg, reg, allow, i, c)
		blocked, _, _ := pol.Evaluate(findings, false, false)

		if c.Kind == "positive" {
			positives++
			// Per-rule recall is only meaningful for unambiguous single-rule
			// cases; overlapping expectations can legitimately shadow a
			// narrower rule with a longer match.
			if len(c.Rules) == 1 {
				rulePos[c.Rules[0]]++
			}
			cat := c.Category
			if cat == "" {
				cat = "uncategorized"
			}
			if cats[cat] == nil {
				cats[cat] = &byCategory{}
			}
			cats[cat].pos++

			hit := ""
			present := map[string]bool{}
			for _, f := range findings {
				present[f.RuleID] = true
			}
			for _, want := range c.Rules {
				if present[want] {
					hit = want
					if len(c.Rules) == 1 {
						ruleTP[want]++
					}
				}
			}
			if hit == "" {
				fn++
				missed = append(missed, fmt.Sprintf("%s (want %s, got %v)", c.ID, strings.Join(c.Rules, "|"), ruleIDs(findings)))
			} else {
				tp++
				cats[cat].tp++
			}
			if blocked {
				blockTP++
			} else {
				blockFN++
			}
		} else {
			negatives++
			if len(findings) == 0 {
				tn++
			} else {
				fp++
				falsePositives = append(falsePositives, fmt.Sprintf("%s (got %s)", c.ID, describe(findings)))
			}
			if blocked {
				blockFP++
			}
		}
	}

	t.Logf("corpus: %d cases (%d positive, %d negative)", len(cases), positives, negatives)
	t.Logf("detection: TP=%d FN=%d FP=%d TN=%d", tp, fn, fp, tn)
	t.Logf("detection: precision=%.1f%% recall=%.1f%% FPR=%.1f%% FNR=%.1f%%",
		pct(tp, tp+fp), pct(tp, tp+fn), pct(fp, fp+tn), pct(fn, fn+tp))
	t.Logf("blocking:  TP=%d FN=%d FP=%d precision=%.1f%% recall=%.1f%%",
		blockTP, blockFN, blockFP, pct(blockTP, blockTP+blockFP), pct(blockTP, blockTP+blockFN))

	catNames := make([]string, 0, len(cats))
	for c := range cats {
		catNames = append(catNames, c)
	}
	sort.Strings(catNames)
	for _, c := range catNames {
		t.Logf("category %-22s recall=%.0f%% (%d/%d)", c, pct(cats[c].tp, cats[c].pos), cats[c].tp, cats[c].pos)
	}

	ruleNames := make([]string, 0, len(rulePos))
	for r := range rulePos {
		ruleNames = append(ruleNames, r)
	}
	sort.Strings(ruleNames)
	for _, r := range ruleNames {
		if ruleTP[r] < rulePos[r] {
			t.Logf("rule recall %-32s %d/%d", r, ruleTP[r], rulePos[r])
		}
	}
	if len(missed) > 0 {
		t.Logf("missed positives:\n  %s", strings.Join(missed, "\n  "))
	}
	if len(falsePositives) > 0 {
		t.Logf("false positives:\n  %s", strings.Join(falsePositives, "\n  "))
	}

	// These are the stated product targets on this corpus, not looser
	// regression floors. With 38 negatives, one additional false positive
	// (5.3%) breaches the 5% target, so this gate is deliberately tight.
	if recall := pct(tp, tp+fn); recall < 95 {
		t.Fatalf("recall dropped below the 95%% target: %.1f%%", recall)
	}
	if fpr := pct(fp, fp+tn); fpr > 5 {
		t.Fatalf("raw false-positive rate exceeded the 5%% target: %.1f%%", fpr)
	}
	if blockFP > 0 {
		t.Fatalf("negative cases produced blocking false positives: %d", blockFP)
	}
	// Every rule with an unambiguous positive case must be detected by name;
	// an overlapping narrower rule may still shadow a longer match, which is
	// why only single-rule cases are counted per rule.
	for _, r := range ruleNames {
		if rulePos[r] > 0 && ruleTP[r] < rulePos[r] {
			t.Fatalf("rule %s recall dropped to %d/%d", r, ruleTP[r], rulePos[r])
		}
	}
}

func describe(findings []report.Finding) string {
	var parts []string
	for _, f := range findings {
		parts = append(parts, fmt.Sprintf("%s@%d:%d[%s/%s]", f.RuleID, f.Line, f.Column, f.Severity, f.Confidence))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func ruleIDs(findings []report.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			out = append(out, f.RuleID)
		}
	}
	sort.Strings(out)
	return out
}
