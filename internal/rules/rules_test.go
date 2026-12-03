package rules

import (
	"strings"
	"testing"
)

func TestDefaultRegistryCompiles(t *testing.T) {
	reg, err := Default()
	if err != nil {
		t.Fatalf("Default: %v", err)
	}
	if reg.Len() < 20 {
		t.Fatalf("expected a broad rule set, got %d rules", reg.Len())
	}
	seen := map[string]bool{}
	for _, r := range reg.All() {
		if seen[r.ID] {
			t.Fatalf("duplicate rule ID %q", r.ID)
		}
		seen[r.ID] = true
		if r.Severity == "" || r.Category == "" || r.Remediation == "" {
			t.Fatalf("incomplete rule %+v", r)
		}
	}
}

func TestCompileRejectsInvalidRules(t *testing.T) {
	base := func() *Rule {
		return &Rule{
			ID: "test", Description: "d", Category: CatOther,
			Severity: SevLow, BaseConfidence: ConfLow, Pattern: `x`,
			Remediation: "remove it",
		}
	}
	cases := map[string]func(*Rule){
		"empty ID":         func(r *Rule) { r.ID = "" },
		"missing pattern":  func(r *Rule) { r.Pattern = "" },
		"bad regex":        func(r *Rule) { r.Pattern = "(" },
		"bad severity":     func(r *Rule) { r.Severity = "urgent" },
		"bad confidence":   func(r *Rule) { r.BaseConfidence = "sure" },
		"bad category":     func(r *Rule) { r.Category = "misc" },
		"no remediation":   func(r *Rule) { r.Remediation = "" },
		"bad secret group": func(r *Rule) { r.Pattern = `(x)`; r.SecretGroup = 2 },
	}
	for name, mutate := range cases {
		r := base()
		mutate(r)
		if _, err := Compile([]*Rule{r}); err == nil {
			t.Errorf("%s: expected compile error", name)
		}
	}

	dup := base()
	dup2 := base()
	if _, err := Compile([]*Rule{dup, dup2}); err == nil {
		t.Error("duplicate IDs must be rejected")
	}

	entropy := base()
	entropy.Detector = DetEntropy
	entropy.Pattern = ""
	if _, err := Compile([]*Rule{entropy}); err != nil {
		t.Errorf("pattern-less entropy rule should compile: %v", err)
	}
}

func TestMatchLineFamilies(t *testing.T) {
	reg, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		text  string
		rule  string
		value string
	}{
		{"aws", `aws_access_key_id = "AKIAQ7Z2M4X9B6N8V3KL"`, "aws-access-key-id", "AKIAQ7Z2M4X9B6N8V3KL"},
		{"github pat", `token: ghp_0123456789abcdefghijklmnopqrstuvwxyz`, "github-pat", "ghp_0123456789abcdefghijklmnopqrstuvwxyz"},
		{"openai", `OPENAI_API_KEY=sk-proj-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW`, "openai-api-key", "sk-proj-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW"},
		{"stripe live", `STRIPE_KEY=sk_live_aB3dE5fG7hI9jK1lM3nO`, "stripe-live-key", "sk_live_aB3dE5fG7hI9jK1lM3nO"},
		{"stripe test", `STRIPE_KEY=sk_test_aB3dE5fG7hI9jK1lM3nO`, "stripe-test-key", "sk_test_aB3dE5fG7hI9jK1lM3nO"},
		{"slack", `SLACK_TOKEN=xoxb-1234567890-abcdefghij`, "slack-token", "xoxb-1234567890-abcdefghij"},
		{"jwt", `Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`, "jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"},
		{"database uri", `DATABASE_URL=postgres://app:s3cr3tP4ss@db.internal:5432/app`, "database-uri", "postgres://app:s3cr3tP4ss@db.internal:5432"},
		{"generic assignment", `api_key = "Zx9Qw8Er7Ty6Ui5Op4"`, "generic-secret-assignment", "Zx9Qw8Er7Ty6Ui5Op4"},
	}
	for _, c := range cases {
		matches := reg.MatchLine(c.text)
		found := false
		for _, m := range matches {
			if m.Rule.ID == c.rule && m.Value == c.value {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: rule %s did not match %q (matches: %+v)", c.name, c.rule, c.value, matches)
		}
	}
}

// TestEveryPatternRuleHasPrefilter keeps the fast path complete: a new rule
// must declare the literal it needs, or the prefilter would silently skip it.
func TestEveryPatternRuleHasPrefilter(t *testing.T) {
	for _, r := range Definitions() {
		if r.Pattern == "" || r.Detector == DetEntropy {
			continue
		}
		if len(r.Prefilter) == 0 {
			t.Errorf("rule %s has a pattern but no prefilter", r.ID)
		}
		// A prefilter that is not present in the pattern itself cannot be a
		// necessary condition; it is almost always a typo that would suppress
		// the rule entirely.
		pattern := strings.ToLower(strings.ReplaceAll(r.Pattern, `\`, ""))
		for _, p := range r.Prefilter {
			if !strings.Contains(pattern, strings.ToLower(p)) {
				t.Errorf("rule %s prefilter %q is not a literal of its pattern", r.ID, p)
			}
		}
	}
}

// TestPrefilterDoesNotChangeMatches proves the fast path is semantics-preserving:
// every match found without the prefilter must also be found with it, and no
// extra match may appear.
func TestPrefilterDoesNotChangeMatches(t *testing.T) {
	reg, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	corpus := []string{
		`aws_access_key_id = "AKIAQ7Z2M4X9B6N8V3KL"`,
		`aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9Qw8Er7Ty6Ui"`,
		`AIzaSyD9tSrke72Puo3f8Q2Yx4Kq1z9Wm7NvB0`,
		`"private_key": "-----BEGIN PRIVATE KEY-----`,
		`AccountKey=aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO1pQ3rS5tU7vW9xY1zA3bC5dE7==`,
		`DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM3nO1pQ3rS5==`,
		`dop_v1_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO`,
		`token: ghp_0123456789abcdefghijklmnopqrstuvwxyz`,
		`github_pat_11ABCDEFG0aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9dE1fG3hI5jK7lM9nO`,
		`ghs_0123456789abcdefghijklmnopqrstuvwxyz`,
		`gho_0123456789abcdefghijklmnopqrstuvwxyz`,
		`OPENAI_API_KEY=sk-proj-Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW`,
		`STRIPE_KEY=sk_live_aB3dE5fG7hI9jK1lM3nO`,
		`STRIPE_KEY=sk_test_aB3dE5fG7hI9jK1lM3nO`,
		`SLACK_TOKEN=xoxb-1234567890-abcdefghij`,
		`SLACK_WEBHOOK=https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX`,
		`https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz`,
		`NPM_TOKEN=npm_0123456789abcdefghijklmnopqrstuvwxyz`,
		`pypi-AgEIcHlwaS5vcmcCJDZkMjM0NTY3ODkw`,
		`Authorization: Bearer aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5`,
		`jwt_secret = aB3dE5fG7hI9jK1lM3nO`,
		`DATABASE_URL=postgres://app:s3cr3tP4ss@db.internal:5432/app`,
		`api_key = "Zx9Qw8Er7Ty6Ui5Op4"`,
		`"client_secret": "Zx9Qw8Er7Ty6Ui5Op4"`,
		`https://example.com/hook?token=aB3dE5fG7hI9jK1lM3nO5pQ7`,
		`commit author = ordinary configuration text`,
		`aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"`,
		`api_key = "changeme123456"`,
	}
	for _, text := range corpus {
		want := reg.matchLine(text, false)
		got := reg.MatchLine(text)
		if len(want) != len(got) {
			t.Fatalf("prefilter changed match count for %q: %d without, %d with", text, len(want), len(got))
		}
		for i := range want {
			if want[i] != got[i] {
				t.Fatalf("prefilter changed match %d for %q: %+v != %+v", i, text, want[i], got[i])
			}
		}
	}
}

func TestMatchLineRejectsPlaceholders(t *testing.T) {
	reg, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		`aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"`,
		`OPENAI_API_KEY=sk-proj-your-key-here-xxxxxxxxxxxxxxxx`,
		`api_key = "changeme123456"`,
		`DATABASE_URL=postgres://user:changeme@localhost/app`,
	} {
		for _, m := range reg.MatchLine(text) {
			switch m.Rule.ID {
			case "aws-access-key-id", "openai-api-key", "generic-secret-assignment", "database-uri":
				t.Errorf("placeholder matched %s: %q", m.Rule.ID, m.Value)
			}
		}
	}
}

func TestMatchBlockPrivateKey(t *testing.T) {
	reg, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	block := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
	matches := reg.MatchBlock(block)
	found := false
	for _, m := range matches {
		if m.Rule.ID == "private-key-block" && strings.Contains(m.Value, "BEGIN RSA PRIVATE KEY") {
			found = true
		}
	}
	if !found {
		t.Fatalf("private-key-block did not match: %+v", matches)
	}
}

func TestHasContextAndPlaceholder(t *testing.T) {
	r := &Rule{ContextKeywords: []string{"aws", "token"}}
	if !r.HasContext("AWS_ACCESS_KEY") || !r.HasContext("my TOKEN here") {
		t.Fatal("context match failed")
	}
	if r.HasContext("unrelated") {
		t.Fatal("unexpected context match")
	}
	for _, v := range []string{"changeme", "your_key", "EXAMPLE", "xxxxxxxx", "aaaaaaaa", "12345678901234567890", "todo"} {
		if !IsPlaceholder(v) {
			t.Errorf("%q should be a placeholder", v)
		}
	}
	for _, v := range []string{"AKIAQ7Z2M4X9B6N8V3KL", "s3cr3tP4ss"} {
		if IsPlaceholder(v) {
			t.Errorf("%q should not be a placeholder", v)
		}
	}
}
