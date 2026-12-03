// Package allowlist implements suppression: path globs, rule IDs, salted value
// hashes, inline markers and built-in safe patterns.
//
// Suppressed findings are never dropped silently: every decision carries a
// human-readable reason that is surfaced in the report.
package allowlist

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/pushshield/pushshield/internal/rules"
)

// hashPrefix domain-separates value hashes from raw digests.
const hashPrefix = "pushshield:"

// HashValue returns the salted hash stored for value-based suppressions.
func HashValue(value string) string {
	sum := sha256.Sum256([]byte(hashPrefix + strings.TrimSpace(value)))
	return hex.EncodeToString(sum[:])
}

// Entry is one parsed ignore-file entry.
type Entry struct {
	Kind  string // path | rule | value
	Value string
	Line  int
}

// Warning reports a rejected entry.
type Warning struct {
	Code    string
	Message string
}

type pathEntry struct {
	pattern     string
	repoSourced bool
}

// Set is an immutable suppression set. The bool stored with each rule/value
// (and each path entry) records whether the suppression came from the
// repository layer, which may not suppress Critical rules.
type Set struct {
	paths    []pathEntry
	rules    map[string]bool
	values   map[string]bool
	Warnings []Warning
}

// New returns an empty set.
func New() *Set {
	return &Set{rules: map[string]bool{}, values: map[string]bool{}}
}

// ParseIgnore parses `.pushshieldignore` content. Invalid entries are rejected
// with their line number; a malformed file is an error, never a silent pass.
func ParseIgnore(data []byte) ([]Entry, []Warning, error) {
	var entries []Entry
	var warnings []Warning
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		kind, value := "path", text
		if i := strings.Index(text, ":"); i >= 0 {
			k := text[:i]
			if k == "path" || k == "rule" || k == "value" {
				kind = k
				value = strings.TrimSpace(text[i+1:])
			}
		}
		if value == "" {
			return nil, nil, fmt.Errorf(".pushshieldignore line %d: empty %s entry", line, kind)
		}
		switch kind {
		case "path":
			if strings.HasPrefix(value, "/") || strings.Contains(value, "..") {
				return nil, nil, fmt.Errorf(".pushshieldignore line %d: path glob must be repository-relative and must not contain '..'", line)
			}
		case "rule":
			if !regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`).MatchString(value) {
				return nil, nil, fmt.Errorf(".pushshieldignore line %d: %q is not a valid rule ID", line, value)
			}
		case "value":
			v := strings.TrimPrefix(value, "sha256:")
			if len(v) != 64 || !isHex(v) {
				return nil, nil, fmt.Errorf(".pushshieldignore line %d: value entries must be a 64-character sha256 hash (never a plaintext secret)", line)
			}
			value = strings.ToLower(v)
		}
		entries = append(entries, Entry{Kind: kind, Value: value, Line: line})
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return entries, warnings, nil
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// Config is one allowlist layer. RepoSourced marks entries that came from the
// repository (config file or .pushshieldignore); those may never suppress
// Critical rules.
type Config struct {
	Paths       []string
	Rules       []string
	Values      []string
	RepoSourced bool
}

// Load reads the repository ignore file if present and merges allowlist layers
// in order. The ignore file is always treated as repository-sourced.
func Load(repoRoot string, layers ...Config) (*Set, error) {
	s := New()
	if repoRoot != "" {
		if data, err := os.ReadFile(repoRoot + string(os.PathSeparator) + ".pushshieldignore"); err == nil {
			entries, warnings, err := ParseIgnore(data)
			if err != nil {
				return nil, err
			}
			s.Warnings = append(s.Warnings, warnings...)
			for _, e := range entries {
				// The ignore file travels with the repository and is therefore
				// repository-controlled, even though it is not the config file.
				s.add(e.Kind, e.Value, true)
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	for _, layer := range layers {
		for _, p := range layer.Paths {
			s.add("path", p, layer.RepoSourced)
		}
		for _, r := range layer.Rules {
			s.add("rule", r, layer.RepoSourced)
		}
		for _, v := range layer.Values {
			s.add("value", strings.TrimPrefix(v, "sha256:"), layer.RepoSourced)
		}
	}
	return s, nil
}

func (s *Set) add(kind, value string, repoSourced bool) {
	switch kind {
	case "path":
		s.paths = append(s.paths, pathEntry{pattern: value, repoSourced: repoSourced})
	case "rule":
		key := strings.ToLower(value)
		// A user-level entry wins over a repository entry for the same key, so
		// a repository cannot revoke a suppression the user explicitly chose.
		if prev, ok := s.rules[key]; !ok || (prev && !repoSourced) {
			s.rules[key] = repoSourced
		}
	case "value":
		key := strings.ToLower(value)
		if prev, ok := s.values[key]; !ok || (prev && !repoSourced) {
			s.values[key] = repoSourced
		}
	}
}

// Decision explains a suppression outcome.
type Decision struct {
	Suppressed bool
	Reason     string
	// Warning is non-empty when a suppression attempt was refused.
	Warning string
}

// Check evaluates every suppression mechanism for one finding.
// lineText is the full added line (for the inline marker).
func (s *Set) Check(rule *rules.Rule, file string, line int, value, lineText string) Decision {
	if s == nil {
		return Decision{}
	}
	if reason, ok, refused := inlineMarker(lineText, rule, line); ok || refused {
		if refused {
			return Decision{Warning: "inline suppression refused: Critical categories require explicit user-level configuration"}
		}
		return Decision{Suppressed: true, Reason: reason}
	}

	// A repository (or a .pushshieldignore that travels with it) must not be
	// able to switch off detection for a severity the policy blocks: a cloned
	// config could otherwise allowlist the user's own newly added key.
	protected := rules.SeverityRank(rule.Severity) >= rules.SeverityRank(rules.SevHigh)

	if repoSourced, ok := s.rules[strings.ToLower(rule.ID)]; ok {
		if protected && repoSourced {
			return Decision{Warning: "repository allowlist refused: blocking-severity rules require explicit user-level configuration"}
		}
		return Decision{Suppressed: true, Reason: fmt.Sprintf("rule %s is allowlisted", rule.ID)}
	}

	for _, entry := range s.paths {
		if MatchGlob(entry.pattern, file) {
			if protected && entry.repoSourced {
				return Decision{Warning: "repository path allowlist refused: blocking-severity rules require explicit user-level configuration"}
			}
			return Decision{Suppressed: true, Reason: fmt.Sprintf("path matches allowlist glob %q", entry.pattern)}
		}
	}

	if len(value) > 0 {
		if repoSourced, ok := s.values[HashValue(value)]; ok {
			if protected && repoSourced {
				return Decision{Warning: "repository value allowlist refused: blocking-severity rules require explicit user-level configuration"}
			}
			return Decision{Suppressed: true, Reason: "value matches a salted allowlist hash"}
		}
	}

	if reason, ok := safePattern(file, value); ok {
		return Decision{Suppressed: true, Reason: reason}
	}
	return Decision{}
}

// inlineMarker finds `pushshield:ignore <rule-id>` on the same line.
func inlineMarker(lineText string, rule *rules.Rule, line int) (string, bool, bool) {
	idx := strings.Index(lineText, "pushshield:ignore")
	if idx < 0 {
		return "", false, false
	}
	rest := strings.TrimSpace(lineText[idx+len("pushshield:ignore"):])
	// Take the first token; accept a trailing comment.
	token := rest
	if i := strings.IndexAny(token, " \t"); i >= 0 {
		token = token[:i]
	}
	token = strings.TrimSpace(token)
	if token == "" || token != rule.ID {
		return "", false, false
	}
	if rules.SeverityRank(rule.Severity) >= 3 {
		return "", false, true
	}
	return fmt.Sprintf("inline marker for %s on line %d", rule.ID, line), true, false
}

// lockfileNames are manifest lockfiles whose digests are not credentials.
var lockfileNames = map[string]bool{
	"package-lock.json": true,
	"yarn.lock":         true,
	"pnpm-lock.yaml":    true,
	"go.sum":            true,
	"Cargo.lock":        true,
	"poetry.lock":       true,
	"composer.lock":     true,
	"Gemfile.lock":      true,
}

// safePattern recognizes known-benign shapes, reported as suppressed.
func safePattern(file, value string) (string, bool) {
	base := file
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if lockfileNames[base] {
		if looksLikeDigest(value) {
			return "lockfile integrity hash (not a credential)", true
		}
	}
	if looksLikeDigest(value) && strings.Contains(file, "testdata/") {
		return "fixture digest under testdata/", true
	}
	return "", false
}

var digestRe = regexp.MustCompile(`^(?:sha(?:1|256|384|512)-)?[A-Za-z0-9+/=]{32,}$`)

func looksLikeDigest(v string) bool {
	if !digestRe.MatchString(v) {
		return false
	}
	// Digests are pure hex or base64 without separators.
	return !strings.ContainsAny(v, "_-.")
}

// MatchGlob matches a repository-relative slash path against a glob supporting
// `*`, `?` and `**`.
func MatchGlob(pattern, name string) bool {
	return matchSegments(strings.Split(pattern, "/"), strings.Split(name, "/"))
}

func matchSegments(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		if matchSegments(pat[1:], name) {
			return true
		}
		if len(name) > 0 {
			return matchSegments(pat, name[1:])
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	ok, err := matchSegment(pat[0], name[0])
	if err != nil || !ok {
		return false
	}
	return matchSegments(pat[1:], name[1:])
}

func matchSegment(pattern, s string) (bool, error) {
	// path.Match operates on one segment; '[' is supported.
	return matchSimple(pattern, s)
}

func matchSimple(pattern, s string) (bool, error) {
	pi, si := 0, 0
	star := -1
	match := 0
	for si < len(s) {
		switch {
		case pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]):
			pi++
			si++
		case pi < len(pattern) && pattern[pi] == '*':
			star = pi
			match = si
			pi++
		case star >= 0:
			pi = star + 1
			match++
			si = match
		default:
			return false, nil
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern), nil
}
