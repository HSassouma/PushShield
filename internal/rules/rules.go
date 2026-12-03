// Package rules holds the data-driven detection registry. Every rule declares
// its ID, category, severity, confidence, pattern and remediation; the engine
// holds no rule-specific code.
package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Categories from the JSON contract.
const (
	CatCloud      = "cloud-credentials"
	CatAPIKey     = "api-key"
	CatPrivateKey = "private-key"
	CatDatabase   = "database-credential"
	CatToken      = "token"
	CatJWT        = "jwt"
	CatWebhook    = "webhook"
	CatPassword   = "password"
	CatOther      = "other"
)

// Severities.
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
)

// Confidences.
const (
	ConfCertain = "certain"
	ConfHigh    = "high"
	ConfMedium  = "medium"
	ConfLow     = "low"
)

// Detector kinds.
const (
	DetPattern        = "pattern"
	DetEntropy        = "entropy"
	DetPatternContext = "pattern+context"
)

// Rule is one detection rule.
type Rule struct {
	ID              string
	Description     string
	Category        string
	Severity        string
	BaseConfidence  string
	Pattern         string
	SecretGroup     int
	Multiline       bool
	Detector        string
	RequireContext  bool
	ContextKeywords []string
	EntropyFloor    float64
	TestMode        bool
	Remediation     string
	// Prefilter lists substrings of which at least one must appear for the rule
	// to be able to match. It is a pure fast path: comparing filtered and
	// unfiltered matching must always yield identical results. Matching is
	// case-insensitive, so a prefilter may only ever be broader than the regex.
	Prefilter []string
	// Validator performs an offline structural check; false means the match is
	// structurally impossible and must be dropped.
	Validator func(string) bool

	re  *regexp.Regexp
	pre []string // lower-cased Prefilter
}

// Registry is an immutable set of compiled rules.
type Registry struct {
	rules []*Rule
	byID  map[string]*Rule
	line  []*Rule
	block []*Rule
}

// Compile validates and compiles a rule set.
func Compile(list []*Rule) (*Registry, error) {
	reg := &Registry{byID: map[string]*Rule{}}
	for _, r := range list {
		if r.ID == "" {
			return nil, fmt.Errorf("rule with empty ID")
		}
		if _, dup := reg.byID[r.ID]; dup {
			return nil, fmt.Errorf("rule %s: duplicate ID", r.ID)
		}
		if err := validateMeta(r); err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		if r.Pattern == "" {
			// Pattern-less rules (entropy) are metadata only.
			if r.Detector != DetEntropy {
				return nil, fmt.Errorf("rule %s: missing pattern", r.ID)
			}
			reg.rules = append(reg.rules, r)
			reg.byID[r.ID] = r
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		if r.SecretGroup < 0 || r.SecretGroup > re.NumSubexp() {
			return nil, fmt.Errorf("rule %s: secretGroup %d out of range (%d groups)", r.ID, r.SecretGroup, re.NumSubexp())
		}
		r.re = re
		for _, p := range r.Prefilter {
			if p == "" {
				return nil, fmt.Errorf("rule %s: empty prefilter entry", r.ID)
			}
			r.pre = append(r.pre, strings.ToLower(p))
		}
		reg.rules = append(reg.rules, r)
		reg.byID[r.ID] = r
		if r.Multiline {
			reg.block = append(reg.block, r)
		} else {
			reg.line = append(reg.line, r)
		}
	}
	sort.Slice(reg.rules, func(i, j int) bool { return reg.rules[i].ID < reg.rules[j].ID })
	return reg, nil
}

func validateMeta(r *Rule) error {
	switch r.Severity {
	case SevCritical, SevHigh, SevMedium, SevLow:
	default:
		return fmt.Errorf("unknown severity %q", r.Severity)
	}
	switch r.BaseConfidence {
	case ConfCertain, ConfHigh, ConfMedium, ConfLow:
	default:
		return fmt.Errorf("unknown confidence %q", r.BaseConfidence)
	}
	switch r.Category {
	case CatCloud, CatAPIKey, CatPrivateKey, CatDatabase, CatToken, CatJWT, CatWebhook, CatPassword, CatOther:
	default:
		return fmt.Errorf("unknown category %q", r.Category)
	}
	if r.Remediation == "" {
		return fmt.Errorf("missing remediation")
	}
	if r.Pattern == "" && r.Detector != DetEntropy {
		return fmt.Errorf("missing pattern")
	}
	return nil
}

// All returns rules sorted by ID.
func (r *Registry) All() []*Rule { return r.rules }

// Get looks up a rule by ID.
func (r *Registry) Get(id string) (*Rule, bool) {
	rule, ok := r.byID[id]
	return rule, ok
}

// Len reports the number of rules.
func (r *Registry) Len() int { return len(r.rules) }

// Match is one raw pattern hit.
type Match struct {
	Rule       *Rule
	Value      string
	Start, End int // byte offsets within the scanned text
}

// MatchLine runs every single-line rule over text.
func (r *Registry) MatchLine(text string) []Match {
	return r.matchLine(text, true)
}

// matchLine is MatchLine with an option to bypass the prefilter. Tests use the
// unfiltered path as the reference to prove the prefilter never changes results.
func (r *Registry) matchLine(text string, usePrefilter bool) []Match {
	lower := ""
	if usePrefilter {
		lower = strings.ToLower(text)
	}
	var out []Match
	for _, rule := range r.line {
		if usePrefilter && !rule.prefilterHit(lower) {
			continue
		}
		locs := rule.re.FindAllStringSubmatchIndex(text, -1)
		for _, loc := range locs {
			start, end := loc[0], loc[1]
			if rule.SecretGroup > 0 {
				gi := rule.SecretGroup * 2
				if gi+1 >= len(loc) || loc[gi] < 0 {
					continue
				}
				start, end = loc[gi], loc[gi+1]
			}
			value := text[start:end]
			if rule.Validator != nil && !rule.Validator(value) {
				continue
			}
			out = append(out, Match{Rule: rule, Value: value, Start: start, End: end})
		}
	}
	return out
}

// MatchBlock runs multi-line rules over a contiguous added-line window.
func (r *Registry) MatchBlock(text string) []Match {
	lower := strings.ToLower(text)
	var out []Match
	for _, rule := range r.block {
		if !rule.prefilterHit(lower) {
			continue
		}
		locs := rule.re.FindAllStringSubmatchIndex(text, -1)
		for _, loc := range locs {
			start, end := loc[0], loc[1]
			if rule.SecretGroup > 0 {
				gi := rule.SecretGroup * 2
				if gi+1 >= len(loc) || loc[gi] < 0 {
					continue
				}
				start, end = loc[gi], loc[gi+1]
			}
			out = append(out, Match{Rule: rule, Value: text[start:end], Start: start, End: end})
		}
	}
	return out
}

// prefilterHit reports whether lower (the lower-cased scanned text) contains a
// required substring. A rule without prefilters always passes.
func (r *Rule) prefilterHit(lower string) bool {
	if len(r.pre) == 0 {
		return true
	}
	for _, p := range r.pre {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// HasContext reports whether text contains one of the rule's context keywords.
func (r *Rule) HasContext(text string) bool {
	lower := strings.ToLower(text)
	for _, k := range r.ContextKeywords {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

// SeverityRank orders severities 0..3.
func SeverityRank(s string) int {
	switch strings.ToLower(s) {
	case SevLow:
		return 0
	case SevMedium:
		return 1
	case SevHigh:
		return 2
	case SevCritical:
		return 3
	}
	return 0
}

// ConfidenceRank orders confidences 0..3.
func ConfidenceRank(c string) int {
	switch strings.ToLower(c) {
	case ConfLow:
		return 0
	case ConfMedium:
		return 1
	case ConfHigh:
		return 2
	case ConfCertain:
		return 3
	}
	return 0
}

// ConfidenceName maps a rank back to its name.
func ConfidenceName(rank int) string {
	switch {
	case rank <= 0:
		return ConfLow
	case rank == 1:
		return ConfMedium
	case rank == 2:
		return ConfHigh
	default:
		return ConfCertain
	}
}

// SeverityName maps a rank back to its name.
func SeverityName(rank int) string {
	switch {
	case rank <= 0:
		return SevLow
	case rank == 1:
		return SevMedium
	case rank == 2:
		return SevHigh
	default:
		return SevCritical
	}
}

// IsPlaceholder rejects obvious documentation/test placeholders.
func IsPlaceholder(v string) bool {
	l := strings.ToLower(v)
	markers := []string{
		"example", "your_", "your-", "yourkey", "xxxx", "dummy", "placeholder",
		"changeme", "change_me", "redacted", "fake", "sample", "insert_",
		"<", ">", "***", "...", "todo", "notarealkey", "test_key", "testkey",
		// Indirect references are not literal credentials.
		"process.env", "os.environ", "os.getenv", "system.getenv", "getenv(",
		"env[", "${", "{{", "<%", "secrets.",
	}
	for _, m := range markers {
		if strings.Contains(l, m) {
			return true
		}
	}
	// Long runs of a single character and simple ascending digit runs.
	if len(v) >= 8 {
		allSame := true
		for i := 1; i < len(v); i++ {
			if v[i] != v[0] {
				allSame = false
				break
			}
		}
		if allSame {
			return true
		}
	}
	if strings.Contains(v, "0000000000") || strings.Contains(v, "12345678901234567890") {
		return true
	}
	return false
}
