package allowlist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pushshield/pushshield/internal/rules"
)

func TestHashValueIsDeterministicAndNotPlaintext(t *testing.T) {
	h1 := HashValue("AKIAQ7Z2M4X9B6N8V3KL")
	h2 := HashValue("  AKIAQ7Z2M4X9B6N8V3KL  ")
	if h1 != h2 {
		t.Fatal("hash must trim surrounding whitespace")
	}
	if len(h1) != 64 || !isHex(h1) {
		t.Fatalf("unexpected hash shape: %q", h1)
	}
	if strings.Contains(h1, "AKIA") {
		t.Fatal("hash must not contain the plaintext")
	}
}

func TestParseIgnoreValid(t *testing.T) {
	data := []byte(`
# comment
path:deploy/*.env
rule:aws-access-key-id
value:sha256:` + strings.Repeat("a", 64) + `
plain/path/*.pem
`)
	entries, _, err := ParseIgnore(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Kind != "path" || entries[0].Value != "deploy/*.env" || entries[0].Line != 3 {
		t.Fatalf("unexpected path entry: %+v", entries[0])
	}
	if entries[1].Kind != "rule" || entries[1].Value != "aws-access-key-id" {
		t.Fatalf("unexpected rule entry: %+v", entries[1])
	}
	if entries[2].Kind != "value" || entries[2].Value != strings.Repeat("a", 64) {
		t.Fatalf("unexpected value entry: %+v", entries[2])
	}
	if entries[3].Kind != "path" {
		t.Fatalf("bare line must default to path: %+v", entries[3])
	}
}

func TestParseIgnoreRejectsDangerousEntries(t *testing.T) {
	cases := map[string]string{
		"absolute path":    "path:/etc/passwd",
		"parent traversal": "path:../outside",
		"bad rule id":      "rule:Not A Rule",
		"plaintext value":  "value:AKIAQ7Z2M4X9B6N8V3KL",
		"short hash":       "value:sha256:abc",
		"empty value":      "rule:",
	}
	for name, input := range cases {
		if _, _, err := ParseIgnore([]byte(input)); err == nil {
			t.Errorf("%s: expected error for %q", name, input)
		}
	}
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"*.env", "deploy.env", true},
		{"*.env", "deploy/prod.env", false},
		{"**/*.env", "deploy/prod.env", true},
		{"**/*.env", "prod.env", true},
		{"config/**", "config/prod/key.txt", true},
		{"config/**", "config", true},
		{"a?c.txt", "abc.txt", true},
		{"a?c.txt", "ac.txt", false},
		{"exact/path.txt", "exact/path.txt", true},
		{"exact/path.txt", "exact/other.txt", false},
		{"**", "any/path/at/all", true},
	}
	for _, c := range cases {
		if got := MatchGlob(c.pattern, c.name); got != c.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

func rule(id, sev string) *rules.Rule {
	return &rules.Rule{ID: id, Severity: sev}
}

func TestCheckRulePathValueAndInline(t *testing.T) {
	high := rule("test-high", rules.SevHigh)
	value := "AKIAQ7Z2M4X9B6N8V3KL"

	s := New()
	s.rules["test-high"] = false
	if d := s.Check(high, "a.txt", 1, value, ""); !d.Suppressed || !strings.Contains(d.Reason, "rule test-high") {
		t.Fatalf("rule allowlist failed: %+v", d)
	}

	s = New()
	s.paths = []pathEntry{{pattern: "deploy/*.env"}}
	if d := s.Check(high, "deploy/prod.env", 1, value, ""); !d.Suppressed || !strings.Contains(d.Reason, "path matches") {
		t.Fatalf("path allowlist failed: %+v", d)
	}
	if d := s.Check(high, "src/prod.env", 1, value, ""); d.Suppressed {
		t.Fatalf("unrelated path suppressed: %+v", d)
	}

	s = New()
	s.values[HashValue(value)] = false
	if d := s.Check(high, "a.txt", 1, value, ""); !d.Suppressed || !strings.Contains(d.Reason, "salted") {
		t.Fatalf("value allowlist failed: %+v", d)
	}

	s = New()
	if d := s.Check(high, "a.txt", 7, value, "x = 1 # pushshield:ignore test-high"); !d.Suppressed || !strings.Contains(d.Reason, "line 7") {
		t.Fatalf("inline marker failed: %+v", d)
	}
	if d := s.Check(high, "a.txt", 1, value, "x = 1 # pushshield:ignore other-rule"); d.Suppressed {
		t.Fatalf("inline marker for another rule suppressed: %+v", d)
	}
}

func TestCheckRefusesCriticalRepoSuppressions(t *testing.T) {
	critical := rule("test-critical", rules.SevCritical)
	value := "AKIAQ7Z2M4X9B6N8V3KL"

	s := New()
	s.rules["test-critical"] = false
	if d := s.Check(critical, "a.txt", 1, value, ""); !d.Suppressed || !strings.Contains(d.Reason, "rule test-critical") {
		t.Fatalf("user-level critical rule suppression should apply: %+v", d)
	}

	// A repository-sourced entry for a critical rule is refused with a warning.
	s = New()
	s.add("rule", "test-critical", true)
	if d := s.Check(critical, "a.txt", 1, value, ""); d.Suppressed || d.Warning == "" {
		t.Fatalf("repo critical suppression must be refused: %+v", d)
	}

	// Repository-sourced paths and values are refused for critical rules too.
	s = New()
	s.add("path", "**", true)
	if d := s.Check(critical, "a.txt", 1, value, ""); d.Suppressed || d.Warning == "" {
		t.Fatalf("repo critical path suppression must be refused: %+v", d)
	}
	s = New()
	s.add("value", HashValue(value), true)
	if d := s.Check(critical, "a.txt", 1, value, ""); d.Suppressed || d.Warning == "" {
		t.Fatalf("repo critical value suppression must be refused: %+v", d)
	}

	// Inline suppression of a critical rule is always refused.
	s = New()
	if d := s.Check(critical, "a.txt", 1, value, "x # pushshield:ignore test-critical"); d.Suppressed || d.Warning == "" {
		t.Fatalf("critical inline suppression must be refused: %+v", d)
	}
}

// A cloned repository ships both .pushshield.json and .pushshieldignore. If
// either could allowlist a blocking-severity rule, cloning a repo would disable
// protection for the user's own new credentials. Only user-level configuration
// may do that.
func TestRepoAllowlistCannotSuppressBlockingSeverity(t *testing.T) {
	high := rule("test-high", rules.SevHigh)
	value := "AKIAQ7Z2M4X9B6N8V3KL"

	for _, tc := range []struct {
		name  string
		setup func(*Set)
	}{
		{"rule", func(s *Set) { s.add("rule", "test-high", true) }},
		{"path", func(s *Set) { s.add("path", "**", true) }},
		{"value", func(s *Set) { s.add("value", HashValue(value), true) }},
	} {
		s := New()
		tc.setup(s)
		d := s.Check(high, "leak.env", 1, value, "")
		if d.Suppressed {
			t.Fatalf("repo %s allowlist suppressed a high-severity finding", tc.name)
		}
		if d.Warning == "" {
			t.Fatalf("repo %s refusal produced no warning", tc.name)
		}
	}

	// The same entries are honored when the user provides them.
	s := New()
	s.add("rule", "test-high", false)
	if d := s.Check(high, "leak.env", 1, value, ""); !d.Suppressed {
		t.Fatalf("user-level high-severity suppression must apply: %+v", d)
	}

	// Non-blocking severities remain suppliable by the repository.
	medium := rule("test-medium", rules.SevMedium)
	s = New()
	s.add("rule", "test-medium", true)
	if d := s.Check(medium, "leak.env", 1, value, ""); !d.Suppressed {
		t.Fatalf("repo suppression of a non-blocking severity should apply: %+v", d)
	}
}

func TestIgnoreFileCannotSuppressCriticalRule(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".pushshieldignore"), []byte("rule:test-critical\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	critical := rule("test-critical", rules.SevCritical)
	if d := s.Check(critical, "a.txt", 1, "", ""); d.Suppressed || d.Warning == "" {
		t.Fatalf(".pushshieldignore must not suppress a Critical rule: %+v", d)
	}
}

func TestCheckSafePatterns(t *testing.T) {
	high := rule("test-high", rules.SevHigh)
	digest := strings.Repeat("a", 64)
	s := New()
	if d := s.Check(high, "package-lock.json", 1, digest, ""); !d.Suppressed || !strings.Contains(d.Reason, "lockfile") {
		t.Fatalf("lockfile digest should be suppressed: %+v", d)
	}
	if d := s.Check(high, "testdata/keys.txt", 1, digest, ""); !d.Suppressed || !strings.Contains(d.Reason, "fixture") {
		t.Fatalf("testdata digest should be suppressed: %+v", d)
	}
	if d := s.Check(high, "src/key.txt", 1, digest, ""); d.Suppressed {
		t.Fatalf("digest outside safe contexts must not be suppressed: %+v", d)
	}
}

func TestUserCriticalSuppressionSurvivesRepoLayer(t *testing.T) {
	s, err := Load("",
		Config{Rules: []string{"test-critical"}},
		Config{Rules: []string{"test-critical", "test-high"}, RepoSourced: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	critical := rule("test-critical", rules.SevCritical)
	if d := s.Check(critical, "a.txt", 1, "", ""); !d.Suppressed {
		t.Fatalf("user-level critical suppression was revoked by the repo layer: %+v", d)
	}
	// A repository entry for a blocking severity must be refused even when the
	// user has a different suppression in the same set.
	high := rule("test-high", rules.SevHigh)
	if d := s.Check(high, "a.txt", 1, "", ""); d.Suppressed || d.Warning == "" {
		t.Fatalf("repo high-severity suppression must be refused: %+v", d)
	}
}

func TestLoadReadsIgnoreFileAndConfig(t *testing.T) {
	root := t.TempDir()
	content := "path:deploy/*.env\nrule:test-high\n"
	if err := os.WriteFile(filepath.Join(root, ".pushshieldignore"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(root, Config{Paths: []string{"config/*.yaml"}, Rules: []string{"test-other"}})
	if err != nil {
		t.Fatal(err)
	}
	// Non-blocking severities load from both layers; blocking severities from a
	// repository layer are refused (see TestRepoAllowlistCannotSuppressBlockingSeverity).
	medium := rule("test-medium", rules.SevMedium)
	if d := s.Check(medium, "deploy/prod.env", 1, "", ""); !d.Suppressed {
		t.Fatalf("ignore-file path not loaded: %+v", d)
	}
	if d := s.Check(medium, "config/app.yaml", 1, "", ""); !d.Suppressed {
		t.Fatalf("config path not loaded: %+v", d)
	}
	if d := s.Check(rule("test-other", rules.SevMedium), "a.txt", 1, "", ""); !d.Suppressed {
		t.Fatalf("config rule not loaded: %+v", d)
	}
	high := rule("test-high", rules.SevHigh)
	if d := s.Check(high, "deploy/prod.env", 1, "", ""); d.Suppressed || d.Warning == "" {
		t.Fatalf("ignore-file must not suppress a blocking severity: %+v", d)
	}
}

func TestLoadRejectsMalformedIgnoreFile(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".pushshieldignore"), []byte("path:../escape\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root); err == nil {
		t.Fatal("malformed ignore file must be an error, not a silent pass")
	}
}
