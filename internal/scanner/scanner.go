// Package scanner ties the diff parser, rule registry, entropy detector,
// context analyzer and suppressor into a single streaming detection pass.
package scanner

import (
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/pushshield/pushshield/internal/allowlist"
	"github.com/pushshield/pushshield/internal/config"
	"github.com/pushshield/pushshield/internal/diffscan"
	"github.com/pushshield/pushshield/internal/entropy"
	"github.com/pushshield/pushshield/internal/logging"
	"github.com/pushshield/pushshield/internal/report"
	"github.com/pushshield/pushshield/internal/rules"
)

// Options configures a scan.
type Options struct {
	Cfg      *config.Effective
	Registry *rules.Registry
	Allow    *allowlist.Set
	Log      *logging.Logger
	// OnCommit receives per-commit extraction telemetry.
	OnCommit func(diffscan.CommitStat)
}

// Result is the output of one detection pass.
type Result struct {
	Findings   []report.Finding
	Warnings   []report.Warning
	Stats      diffscan.Stats
	Suppressed int
}

type rawFinding struct {
	finding   report.Finding
	startLine int
	endLine   int
	startCol  int
	endCol    int
	length    int
	order     int
}

type collector struct {
	opts  Options
	raw   []rawFinding
	seq   int
	warns []report.Warning
	stats diffscan.Stats
}

// Run performs detection over a `git log -p` stream.
func Run(r io.Reader, opts Options) (*Result, error) {
	if opts.Log == nil {
		opts.Log = logging.Discard()
	}
	c := &collector{opts: opts}
	p := diffscan.NewParser(diffscan.Callbacks{
		OnLine:   c.onLine,
		OnBlock:  c.onBlock,
		OnCommit: opts.OnCommit,
	})
	p.Limits = diffscan.Limits{
		MaxCommits:    opts.Cfg.MaxCommits,
		MaxPatchBytes: opts.Cfg.MaxPatchBytes,
		MaxFileBytes:  opts.Cfg.MaxFileBytes,
		MaxLineBytes:  opts.Cfg.MaxLineBytes,
	}
	if err := p.Parse(r); err != nil {
		return nil, err
	}
	c.stats = p.Stats()
	res := c.resolve()
	return res, nil
}

func (c *collector) onLine(l diffscan.Line) {
	cfg := c.opts.Cfg
	lineText := l.Text
	matches := c.opts.Registry.MatchLine(lineText)

	// Entropy candidates not already covered by a pattern match.
	if cfg.Entropy {
		for _, cand := range c.entropyCandidates(lineText, matches, l.File) {
			m := rules.Match{
				Rule:  rules.EntropyRule,
				Value: cand.value,
				Start: cand.start,
				End:   cand.end,
			}
			matches = append(matches, m)
		}
	}

	for _, m := range matches {
		if m.Rule == nil {
			continue
		}
		value := m.Value
		if value == "" {
			continue
		}
		sev, conf, detector := c.classify(m.Rule, lineText, l.File, value)
		decision := c.opts.Allow.Check(m.Rule, l.File, l.Line, value, lineText)
		if decision.Warning != "" {
			c.warns = append(c.warns, report.Warning{Code: "suppression-refused", Message: decision.Warning, File: strptr(l.File)})
		}
		startRune := utf8.RuneCountInString(lineText[:m.Start])
		endRune := startRune + utf8.RuneCountInString(value)
		f := report.Finding{
			ID:          report.FindingID(m.Rule.ID, l.File, l.Line, l.Commit, report.NormalizeValue(value)),
			RuleID:      m.Rule.ID,
			Detector:    detector,
			Category:    m.Rule.Category,
			Severity:    sev,
			Confidence:  conf,
			Description: m.Rule.Description,
			File:        l.File,
			Line:        l.Line,
			Column:      startRune + 1,
			Commit:      l.Commit,
			Remediation: m.Rule.Remediation,
			Suppressed:  decision.Suppressed,
		}
		if decision.Suppressed {
			reason := decision.Reason
			f.SuppressionReason = &reason
		}
		preview := report.MaskPreview(value, cfg.IncludePreview)
		f.MaskedPreview = preview
		c.raw = append(c.raw, rawFinding{
			finding:   f,
			startLine: l.Line,
			endLine:   l.Line,
			startCol:  startRune + 1,
			endCol:    endRune,
			length:    len(value),
			order:     c.seq,
		})
		c.seq++
	}
}

// onBlock scans contiguous added lines for multi-line rules (PEM blocks).
func (c *collector) onBlock(lines []diffscan.Line) {
	if len(lines) < 2 {
		return
	}
	var b strings.Builder
	offsets := make([]int, len(lines))
	for i, l := range lines {
		offsets[i] = b.Len()
		b.WriteString(l.Text)
		if i < len(lines)-1 {
			b.WriteByte('\n')
		}
	}
	text := b.String()
	for _, m := range c.opts.Registry.MatchBlock(text) {
		startLine, startCol := locate(lines, offsets, m.Start)
		endLine, endCol := locate(lines, offsets, m.End)
		value := m.Value
		sev, conf, detector := c.classify(m.Rule, lines[0].Text, lines[0].File, value)
		decision := c.opts.Allow.Check(m.Rule, lines[0].File, startLine, value, lines[0].Text)
		if decision.Warning != "" {
			c.warns = append(c.warns, report.Warning{Code: "suppression-refused", Message: decision.Warning, File: strptr(lines[0].File)})
		}
		f := report.Finding{
			ID:          report.FindingID(m.Rule.ID, lines[0].File, startLine, lines[0].Commit, report.NormalizeValue(value)),
			RuleID:      m.Rule.ID,
			Detector:    detector,
			Category:    m.Rule.Category,
			Severity:    sev,
			Confidence:  conf,
			Description: m.Rule.Description,
			File:        lines[0].File,
			Line:        startLine,
			Column:      startCol,
			Commit:      lines[0].Commit,
			Remediation: m.Rule.Remediation,
			Suppressed:  decision.Suppressed,
		}
		el, ec := endLine, endCol
		f.EndLine = &el
		f.EndColumn = &ec
		if decision.Suppressed {
			reason := decision.Reason
			f.SuppressionReason = &reason
		}
		f.MaskedPreview = report.MaskPreview(value, c.opts.Cfg.IncludePreview)
		c.raw = append(c.raw, rawFinding{
			finding:   f,
			startLine: startLine,
			endLine:   endLine,
			startCol:  startCol,
			endCol:    endCol,
			length:    len(value),
			order:     c.seq,
		})
		c.seq++
	}
}

func locate(lines []diffscan.Line, offsets []int, offset int) (line, col int) {
	idx := 0
	for i := range offsets {
		if offset >= offsets[i] {
			idx = i
		} else {
			break
		}
	}
	line = lines[idx].Line
	col = utf8.RuneCountInString(lines[idx].Text[:minInt(maxInt(offset-offsets[idx], 0), len(lines[idx].Text))]) + 1
	return line, col
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

type candidate struct {
	start, end int
	value      string
}

// entropyCandidates extracts high-entropy tokens that no pattern matched.
// Public-key material and digest-labelled lines are skipped: their base64/hex
// payload is high entropy by construction but is not a credential.
func (c *collector) entropyCandidates(text string, matches []rules.Match, file string) []candidate {
	if isPublicMaterialFile(file) || hasDigestLabel(text) {
		return nil
	}
	var out []candidate
	covered := make([]bool, len(text))
	for _, m := range matches {
		for i := m.Start; i < m.End && i < len(covered); i++ {
			covered[i] = true
		}
	}
	i := 0
	for i < len(text) {
		if !isTokenByte(text[i]) || text[i] == '=' {
			i++
			continue
		}
		j := i
		for j < len(text) && isTokenByte(text[j]) && text[j] != '=' {
			j++
		}
		// Include a trailing base64 padding run, but not '=' in the middle of
		// an env-style assignment (KEY=value): there the value is its own token.
		k := j
		for k < len(text) && text[k] == '=' {
			k++
		}
		if k < len(text) && isTokenByte(text[k]) {
			k = j
		}
		tok := text[i:k]
		if entropy.Candidate(tok) {
			overlaps := false
			for k := i; k < j; k++ {
				if covered[k] {
					overlaps = true
					break
				}
			}
			if !overlaps && entropy.IsHighEntropy(tok) && !entropy.IsLikelyBenign(tok) && !rules.IsPlaceholder(tok) {
				out = append(out, candidate{start: i, end: j, value: tok})
			}
		}
		i = k
	}
	return out
}

// isPublicMaterialFile reports certificate/public-key containers, whose payload
// is published by design.
func isPublicMaterialFile(file string) bool {
	l := strings.ToLower(file)
	for _, ext := range []string{".pub", ".crt", ".cer"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return false
}

// hasDigestLabel reports lines that identify their value as a digest,
// identifier or encoded non-secret payload rather than a credential. Entropy is
// skipped there; pattern rules still run in full.
func hasDigestLabel(text string) bool {
	l := strings.ToLower(text)
	for _, marker := range []string{
		"sha1:", "sha256:", "sha384:", "sha512:", "checksum", "integrity",
		"private_key_id", "password_hash", "bcrypt", "argon2",
		"git_commit", "commit_sha", "build_sha",
		"data:image/", ";base64,",
	} {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

func isTokenByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' ||
		b == '+' || b == '/' || b == '=' || b == '-' || b == '_'
}

// classify applies the context analyzer and returns the effective severity,
// confidence and detector label.
func (c *collector) classify(rule *rules.Rule, lineText, file, value string) (string, string, string) {
	severity := rule.Severity
	confRank := rules.ConfidenceRank(rule.BaseConfidence)
	detector := rules.DetPattern

	if rule.ID == rules.EntropyRule.ID {
		detector = rules.DetEntropy
		// Entropy alone is capped at Medium and never blocks by default.
		if rules.SeverityRank(severity) > 1 {
			severity = rules.SevMedium
		}
	}

	hasContext := rule.HasContext(lineText) || fileContext(file, rule)
	if c.opts.Cfg.ContextAnalysis {
		if hasContext {
			confRank++
			if detector == rules.DetPattern {
				detector = rules.DetPatternContext
			}
		} else {
			confRank--
			if rule.RequireContext || rule.ID == rules.EntropyRule.ID {
				severity = rules.SeverityName(rules.SeverityRank(severity) - 1)
			}
		}
		if isDocumentation(file) {
			confRank--
		}
		if isSecretFile(file) && hasContext {
			confRank++
		}
	}

	if rule.TestMode && rules.SeverityRank(severity) > 1 {
		severity = rules.SevMedium
	}
	if rules.IsPlaceholder(value) && rule.ID != rules.EntropyRule.ID {
		confRank = 0
		if rules.SeverityRank(severity) > 0 {
			severity = rules.SevLow
		}
	}
	if confRank < 0 {
		confRank = 0
	}
	if confRank > 3 {
		confRank = 3
	}
	return severity, rules.ConfidenceName(confRank), detector
}

func fileContext(file string, rule *rules.Rule) bool {
	l := strings.ToLower(file)
	for _, k := range rule.ContextKeywords {
		if k != "" && strings.Contains(l, k) {
			return true
		}
	}
	return false
}

func isSecretFile(file string) bool {
	l := strings.ToLower(file)
	for _, ext := range []string{".env", ".pem", ".key", ".tf", ".yaml", ".yml", ".json", ".ini", ".cfg", ".conf", ".properties"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return strings.Contains(l, "secret") || strings.Contains(l, "credential")
}

func isDocumentation(file string) bool {
	l := strings.ToLower(file)
	return strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".rst") || strings.HasSuffix(l, ".txt") ||
		strings.Contains(l, "docs/") || strings.Contains(l, "readme")
}

func strptr(s string) *string { return &s }

// resolve applies overlap precedence, deduplicates and sorts findings.
func (c *collector) resolve() *Result {
	raw := c.raw
	// Longest span wins; ties resolve to the higher severity, then rule ID.
	sort.SliceStable(raw, func(i, j int) bool {
		if raw[i].length != raw[j].length {
			return raw[i].length > raw[j].length
		}
		si, sj := rules.SeverityRank(raw[i].finding.Severity), rules.SeverityRank(raw[j].finding.Severity)
		if si != sj {
			return si > sj
		}
		if raw[i].finding.RuleID != raw[j].finding.RuleID {
			return raw[i].finding.RuleID < raw[j].finding.RuleID
		}
		return raw[i].order < raw[j].order
	})

	// Overlap only exists between findings whose line ranges intersect, so
	// bucket accepted findings by line. Comparing every candidate against every
	// accepted finding was quadratic and dominated scans of files containing
	// thousands of high-entropy strings.
	type lineKey struct {
		file, commit string
		line         int
	}
	acceptedByLine := make(map[lineKey][]rawFinding, len(raw))
	var accepted []rawFinding
	for _, cand := range raw {
		dup := false
		for line := cand.startLine; line <= cand.endLine && !dup; line++ {
			for _, a := range acceptedByLine[lineKey{cand.finding.File, cand.finding.Commit, line}] {
				if a.finding.RuleID == cand.finding.RuleID && a.startLine == cand.startLine && a.startCol == cand.startCol {
					dup = true
					break
				}
				if spansOverlap(a, cand) {
					dup = true
					break
				}
			}
		}
		if dup {
			continue
		}
		accepted = append(accepted, cand)
		for line := cand.startLine; line <= cand.endLine; line++ {
			k := lineKey{cand.finding.File, cand.finding.Commit, line}
			acceptedByLine[k] = append(acceptedByLine[k], cand)
		}
	}

	findings := make([]report.Finding, 0, len(accepted))
	suppressed := 0
	seen := map[string]bool{}
	for _, a := range accepted {
		f := a.finding
		key := f.ID + "|" + itoa(f.Line) + "|" + itoa(f.Column)
		if seen[key] {
			continue
		}
		seen[key] = true
		if f.Suppressed {
			suppressed++
		}
		findings = append(findings, f)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		si, sj := rules.SeverityRank(findings[i].Severity), rules.SeverityRank(findings[j].Severity)
		if si != sj {
			return si > sj
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].Column != findings[j].Column {
			return findings[i].Column < findings[j].Column
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	return &Result{Findings: findings, Warnings: c.warns, Stats: c.stats, Suppressed: suppressed}
}

func spansOverlap(a, b rawFinding) bool {
	// Same file and commit only.
	if a.endLine < b.startLine || b.endLine < a.startLine {
		return false
	}
	if a.startLine == b.startLine && a.endLine == b.endLine {
		return a.startCol <= b.endCol && b.startCol <= a.endCol
	}
	return true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
