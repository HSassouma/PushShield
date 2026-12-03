package scanner

import (
	"strings"
	"testing"

	"github.com/pushshield/pushshield/internal/allowlist"
	"github.com/pushshield/pushshield/internal/config"
	"github.com/pushshield/pushshield/internal/logging"
	"github.com/pushshield/pushshield/internal/report"
	"github.com/pushshield/pushshield/internal/rules"
)

const testSHA = "5f2c1a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39"

func patch(file string, added ...string) string {
	var b strings.Builder
	b.WriteString("\x1e" + testSHA + "\x1f1700000000\n")
	b.WriteString("diff --git a/" + file + " b/" + file + "\n")
	b.WriteString("index 111..222 100644\n")
	b.WriteString("--- a/" + file + "\n")
	b.WriteString("+++ b/" + file + "\n")
	b.WriteString("@@ -0,0 +1," + itoa(len(added)) + " @@\n")
	for _, line := range added {
		b.WriteString("+" + line + "\n")
	}
	return b.String()
}

func newScanner(t *testing.T, cfg *config.Effective, allow *allowlist.Set) *Result {
	t.Helper()
	reg, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	if allow == nil {
		allow = allowlist.New()
	}
	if cfg == nil {
		c := config.Defaults()
		cfg = &c
	}
	res, err := Run(strings.NewReader(patch(".env", `AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL`)), Options{
		Cfg: cfg, Registry: reg, Allow: allow, Log: logging.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func findRule(res *Result, id string) *report.Finding {
	for i := range res.Findings {
		if res.Findings[i].RuleID == id {
			return &res.Findings[i]
		}
	}
	return nil
}

func TestDetectsSecretInAddedLineOnly(t *testing.T) {
	reg, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	stream := "\x1e" + testSHA + "\x1f1700000000\n" +
		"diff --git a/app.env b/app.env\n" +
		"index 111..222 100644\n" +
		"--- a/app.env\n" +
		"+++ b/app.env\n" +
		"@@ -1,2 +1,2 @@\n" +
		" AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n" + // context line: not scanned
		"-AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n" + // removed: not scanned
		"+AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n" // added: scanned
	res, err := Run(strings.NewReader(stream), Options{
		Cfg: &cfg, Registry: reg, Allow: allowlist.New(), Log: logging.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(res, "aws-access-key-id")
	if f == nil {
		t.Fatalf("expected aws-access-key-id, got %+v", res.Findings)
	}
	if f.Line != 2 {
		t.Fatalf("finding line = %d, want 2", f.Line)
	}
	if f.Severity != rules.SevHigh || f.Confidence != rules.ConfCertain {
		t.Fatalf("unexpected classification: %+v", f)
	}
	if f.Suppressed || f.MaskedPreview == nil {
		t.Fatalf("expected unsuppressed finding with preview: %+v", f)
	}
	if strings.Contains(*f.MaskedPreview, "Q7Z2M4X9B6N8") {
		t.Fatal("masked preview leaks the secret")
	}
}

func TestPlaceholderIsDowngradedNotBlocking(t *testing.T) {
	reg, _ := rules.Default()
	cfg := config.Defaults()
	res, err := Run(strings.NewReader(patch("app.env", `AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE`)), Options{
		Cfg: &cfg, Registry: reg, Allow: allowlist.New(), Log: logging.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(res, "aws-access-key-id")
	if f == nil {
		t.Skip("placeholder rejected outright by the validator; acceptable")
	}
	if f.Severity != rules.SevLow || f.Confidence != rules.ConfLow {
		t.Fatalf("placeholder must be downgraded: %+v", f)
	}
}

func TestAllowlistSuppressesAndCounts(t *testing.T) {
	cfg := config.Defaults()
	allow, err := allowlist.Load("", allowlist.Config{Rules: []string{"aws-access-key-id"}})
	if err != nil {
		t.Fatal(err)
	}
	res := newScanner(t, &cfg, allow)
	f := findRule(res, "aws-access-key-id")
	if f == nil || !f.Suppressed || f.SuppressionReason == nil {
		t.Fatalf("expected suppressed finding: %+v", res.Findings)
	}
	if res.Suppressed != 1 {
		t.Fatalf("suppressed count = %d, want 1", res.Suppressed)
	}
}

func TestEntropyCappedAndLowConfidence(t *testing.T) {
	reg, _ := rules.Default()
	cfg := config.Defaults()
	secret := "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW"
	res, err := Run(strings.NewReader(patch("app.txt", "value: "+secret)), Options{
		Cfg: &cfg, Registry: reg, Allow: allowlist.New(), Log: logging.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(res, "high-entropy-secret")
	if f == nil {
		t.Fatalf("expected entropy finding, got %+v", res.Findings)
	}
	if rules.SeverityRank(f.Severity) > rules.SeverityRank(rules.SevMedium) {
		t.Fatalf("entropy finding must be capped at medium: %+v", f)
	}
	if f.Confidence != rules.ConfLow {
		t.Fatalf("context-free entropy must be low confidence: %+v", f)
	}
}

func TestLongestSpanWinsPrecedence(t *testing.T) {
	reg, _ := rules.Default()
	cfg := config.Defaults()
	// Both the AWS rule and the generic assignment rule match the same value.
	res, err := Run(strings.NewReader(patch("app.env", `api_key = "AKIAQ7Z2M4X9B6N8V3KL"`)), Options{
		Cfg: &cfg, Registry: reg, Allow: allowlist.New(), Log: logging.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var aws, generic int
	for _, f := range res.Findings {
		switch f.RuleID {
		case "aws-access-key-id":
			aws++
		case "generic-secret-assignment":
			generic++
		}
	}
	if aws != 1 {
		t.Fatalf("expected exactly one AWS finding, got %d (%+v)", aws, res.Findings)
	}
	if generic != 0 {
		t.Fatalf("overlapping generic finding was not suppressed: %+v", res.Findings)
	}
}

func TestDocumentationLowersConfidence(t *testing.T) {
	reg, _ := rules.Default()
	cfg := config.Defaults()
	line := `AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL`

	code, err := Run(strings.NewReader(patch("app.env", line)), Options{
		Cfg: &cfg, Registry: reg, Allow: allowlist.New(), Log: logging.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	docs, err := Run(strings.NewReader(patch("README.md", line)), Options{
		Cfg: &cfg, Registry: reg, Allow: allowlist.New(), Log: logging.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cf, df := findRule(code, "aws-access-key-id"), findRule(docs, "aws-access-key-id")
	if cf == nil || df == nil {
		t.Fatalf("missing findings: code=%+v docs=%+v", code.Findings, docs.Findings)
	}
	if rules.ConfidenceRank(df.Confidence) >= rules.ConfidenceRank(cf.Confidence) {
		t.Fatalf("documentation confidence %q should be lower than code confidence %q", df.Confidence, cf.Confidence)
	}
}

func TestEntropyDisabled(t *testing.T) {
	reg, _ := rules.Default()
	cfg := config.Defaults()
	cfg.Entropy = false
	res, err := Run(strings.NewReader(patch("app.txt", "value: aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW")), Options{
		Cfg: &cfg, Registry: reg, Allow: allowlist.New(), Log: logging.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if findRule(res, "high-entropy-secret") != nil {
		t.Fatalf("entropy disabled but finding present: %+v", res.Findings)
	}
}
