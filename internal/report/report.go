// Package report defines the JSON contract types emitted by every command and
// the single masking choke point used by all output paths.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// SchemaVersion is the contract version. It changes only on breaking changes.
const SchemaVersion = "1.0"

// Tool is the constant tool name.
const Tool = "pushshield"

// Result values.
const (
	ResultAllowed = "allowed"
	ResultBlocked = "blocked"
	ResultError   = "error"
)

// Command values.
const (
	CommandScan          = "scan"
	CommandVersion       = "version"
	CommandInstallHook   = "install-hook"
	CommandUninstallHook = "uninstall-hook"
	CommandConfig        = "config"
)

// Envelope is the single JSON document emitted on stdout in --json mode.
type Envelope struct {
	SchemaVersion string        `json:"schemaVersion"`
	Tool          string        `json:"tool"`
	EngineVersion string        `json:"engineVersion"`
	Command       string        `json:"command"`
	Result        string        `json:"result"`
	GeneratedAt   string        `json:"generatedAt"`
	DurationMs    int64         `json:"durationMs"`
	Error         *ErrorObject  `json:"error"`
	Repository    *Repository   `json:"repository,omitempty"`
	Scan          *Scan         `json:"scan,omitempty"`
	Findings      []Finding     `json:"findings"`
	Summary       *Summary      `json:"summary,omitempty"`
	Policy        *Policy       `json:"policy,omitempty"`
	Warnings      []Warning     `json:"warnings"`
	Suppressed    *int          `json:"suppressedCount,omitempty"`
	Hook          *HookObject   `json:"hook,omitempty"`
	Build         *BuildObject  `json:"build,omitempty"`
	Config        *ConfigObject `json:"config,omitempty"`
}

// ErrorObject is a typed, non-secret-bearing error.
type ErrorObject struct {
	Code    string  `json:"code"`
	Message string  `json:"message"`
	Details *string `json:"details"`
}

// Repository describes the repository under scan.
type Repository struct {
	Root   string  `json:"root"`
	GitDir string  `json:"gitDir"`
	Remote *string `json:"remote"`
	Branch *string `json:"branch"`
	Head   *string `json:"head"`
}

// RefInfo describes one ref update resolved from hook input or CLI context.
type RefInfo struct {
	LocalRef        string `json:"localRef"`
	LocalOID        string `json:"localOid"`
	RemoteRef       string `json:"remoteRef"`
	RemoteOID       string `json:"remoteOid"`
	Type            string `json:"type"`
	CommitsResolved int    `json:"commitsResolved"`
}

// CommitInfo is per-commit metadata from the diff stream.
type CommitInfo struct {
	SHA          string `json:"sha"`
	ShortSHA     string `json:"shortSha"`
	Date         string `json:"date"`
	FilesChanged int    `json:"filesChanged"`
	AddedLines   int    `json:"addedLines"`
}

// Limits echoes the effective scan limits.
type Limits struct {
	MaxCommits    int64 `json:"maxCommits"`
	MaxPatchBytes int64 `json:"maxPatchBytes"`
	MaxFileBytes  int64 `json:"maxFileBytes"`
	MaxLineBytes  int64 `json:"maxLineBytes"`
}

// Scan describes the resolved push scope and extraction telemetry.
type Scan struct {
	Mode                string       `json:"mode"`
	Strategy            string       `json:"strategy"`
	Refs                []RefInfo    `json:"refs"`
	Commits             []CommitInfo `json:"commits"`
	CommitsScanned      int          `json:"commitsScanned"`
	FilesInspected      int          `json:"filesInspected"`
	AddedLinesInspected int          `json:"addedLinesInspected"`
	PatchBytes          int64        `json:"patchBytes"`
	Limits              Limits       `json:"limits"`
	Truncated           bool         `json:"truncated"`
	Incomplete          bool         `json:"incomplete"`
	// UnscannedContent is true when a size limit caused added content to be
	// skipped without examination. Such a scan can never be treated as clean.
	UnscannedContent bool `json:"unscannedContent"`
}

// Finding is one detected credential occurrence.
type Finding struct {
	ID                string  `json:"id"`
	RuleID            string  `json:"ruleId"`
	Detector          string  `json:"detector"`
	Category          string  `json:"category"`
	Severity          string  `json:"severity"`
	Confidence        string  `json:"confidence"`
	Description       string  `json:"description"`
	File              string  `json:"file"`
	Line              int     `json:"line"`
	Column            int     `json:"column"`
	EndLine           *int    `json:"endLine,omitempty"`
	EndColumn         *int    `json:"endColumn,omitempty"`
	Commit            string  `json:"commit"`
	MaskedPreview     *string `json:"maskedPreview"`
	Remediation       string  `json:"remediation"`
	Suppressed        bool    `json:"suppressed"`
	SuppressionReason *string `json:"suppressionReason"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
	Blocking int `json:"blocking"`
}

// Policy echoes the effective policy and every applied relaxation.
type Policy struct {
	BlockSeverities []string     `json:"blockSeverities"`
	MinConfidence   string       `json:"minConfidence"`
	FailClosed      bool         `json:"failClosed"`
	Blocked         bool         `json:"blocked"`
	BlockReason     *string      `json:"blockReason"`
	ConfigSources   []string     `json:"configSources"`
	Relaxations     []Relaxation `json:"relaxations,omitempty"`
}

// Relaxation records one weakening of protection that was actually applied.
type Relaxation struct {
	Key    string `json:"key"`
	From   any    `json:"from"`
	To     any    `json:"to"`
	Source string `json:"source"`
}

// Warning is informational and never carries secret material.
type Warning struct {
	Code    string  `json:"code"`
	Message string  `json:"message"`
	File    *string `json:"file,omitempty"`
	Commit  *string `json:"commit,omitempty"`
}

// HookObject describes hook install/uninstall/status state.
type HookObject struct {
	Path                 string   `json:"path"`
	State                string   `json:"state"`
	Managed              bool     `json:"managed"`
	ChainedHook          *string  `json:"chainedHook"`
	PreviousHookDetected bool     `json:"previousHookDetected"`
	HooksPathSource      string   `json:"hooksPathSource"`
	Warnings             []string `json:"warnings"`
}

// ConfigObject carries config command values.
type ConfigObject struct {
	Path   string            `json:"path"`
	Values map[string]string `json:"values"`
}

// BuildObject carries version command metadata.
type BuildObject struct {
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"goVersion"`
	Platform  string `json:"platform"`
}

// NewEnvelope returns an envelope with required non-null fields initialised.
func NewEnvelope(command, engineVersion string) *Envelope {
	return &Envelope{
		SchemaVersion: SchemaVersion,
		Tool:          Tool,
		EngineVersion: engineVersion,
		Command:       command,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Findings:      []Finding{},
		Warnings:      []Warning{},
	}
}

// Marshal encodes the envelope as one compact JSON document.
func (e *Envelope) Marshal() ([]byte, error) {
	return json.Marshal(e)
}

// Mask produces the only displayable form of a matched value.
//
//	len < 8               -> "" (nothing)
//	8 <= len <= 16        -> first 4 runes only
//	len > 16              -> first 4 + "…" + last 4
//
// The function never returns the full value. runes are used so multi-byte
// UTF-8 cannot be split mid-codepoint.
func Mask(value string) string {
	r := []rune(value)
	n := len(r)
	switch {
	case n < 8:
		return ""
	case n <= 16:
		return string(r[:4])
	default:
		return string(r[:4]) + "…" + string(r[n-4:])
	}
}

// MaskPreview returns the masked preview or nil when previews are disabled.
func MaskPreview(value string, enabled bool) *string {
	if !enabled {
		return nil
	}
	m := Mask(value)
	if m == "" {
		return nil
	}
	return &m
}

// FindingID derives the deterministic finding identifier. The raw value is
// hashed with a domain separator and truncated to 12 lowercase hex characters.
func FindingID(ruleID, file string, line int, commit, normalizedValue string) string {
	h := sha256.New()
	// Length-prefix each component so concatenation is unambiguous.
	for _, part := range []string{ruleID, file, itoa(line), commit, normalizedValue} {
		h.Write([]byte(itoa(len(part))))
		h.Write([]byte(":"))
		h.Write([]byte(part))
		h.Write([]byte("|"))
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// NormalizeValue is the value form fed to the ID hash and value allowlists:
// trimmed, with internal whitespace collapsed. It is never emitted.
func NormalizeValue(v string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(v)), " ")
}
