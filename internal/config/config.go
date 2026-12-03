// Package config implements discovery, strict validation and the asymmetric
// trust merge of PushShield configuration.
//
// Repository configuration is attacker-controlled: it may only tighten the
// effective policy, never relax it. Only the user layer may relax.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Severity/confidence ordering used for comparisons.
var severityOrder = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}
var confidenceOrder = map[string]int{"low": 0, "medium": 1, "high": 2, "certain": 3}

// Severities lists the valid block severities in ascending order.
var Severities = []string{"low", "medium", "high", "critical"}

// Confidences lists the valid confidence levels in ascending order.
var Confidences = []string{"low", "medium", "high", "certain"}

// Policy is the repository/user supplied policy block.
type Policy struct {
	BlockSeverities []string `json:"blockSeverities,omitempty"`
	MinConfidence   *string  `json:"minConfidence,omitempty"`
	FailClosed      *bool    `json:"failClosed,omitempty"`
}

// Detection is the detection/limit block.
type Detection struct {
	Entropy            *bool  `json:"entropy,omitempty"`
	ContextAnalysis    *bool  `json:"contextAnalysis,omitempty"`
	ScanCommitMessages *bool  `json:"scanCommitMessages,omitempty"`
	StrictLargeFiles   *bool  `json:"strictLargeFiles,omitempty"`
	MaxCommits         *int64 `json:"maxCommits,omitempty"`
	MaxPatchBytes      *int64 `json:"maxPatchBytes,omitempty"`
	MaxFileBytes       *int64 `json:"maxFileBytes,omitempty"`
	MaxLineBytes       *int64 `json:"maxLineBytes,omitempty"`
}

// Allowlist is the inline allowlist block (the .pushshieldignore file is the
// other mechanism).
type Allowlist struct {
	Paths  []string `json:"paths,omitempty"`
	Rules  []string `json:"rules,omitempty"`
	Values []string `json:"values,omitempty"`
}

// ReportCfg controls report output.
type ReportCfg struct {
	IncludePreview  *bool `json:"includePreview,omitempty"`
	WriteLastReport *bool `json:"writeLastReport,omitempty"`
}

// File is one parsed configuration layer.
type File struct {
	Schema    string    `json:"$schema,omitempty"`
	Policy    Policy    `json:"policy,omitempty"`
	Detection Detection `json:"detection,omitempty"`
	Allowlist Allowlist `json:"allowlist,omitempty"`
	Report    ReportCfg `json:"report,omitempty"`
}

// Effective is the fully resolved configuration.
type Effective struct {
	BlockSeverities    []string
	MinConfidence      string
	FailClosed         bool
	Entropy            bool
	ContextAnalysis    bool
	ScanCommitMessages bool
	StrictLargeFiles   bool
	MaxCommits         int64
	MaxPatchBytes      int64
	MaxFileBytes       int64
	MaxLineBytes       int64
	AllowPaths         []string
	AllowRules         []string
	AllowValues        []string
	IncludePreview     bool
	WriteLastReport    bool

	// Sources names every layer that contributed, in merge order.
	Sources []string
	// Warnings holds rejected-relaxation and other merge warnings.
	Warnings []Warning
	// Relaxations holds every weakening actually applied (user layer only).
	Relaxations []Relaxation
	// RepoRelaxationsRejected is true when the repo tried to weaken anything.
	RepoRelaxationsRejected bool
	// RepoAllowPaths/Rules/Values hold entries contributed by the repository
	// layer. They are kept separate because repository-controlled entries may
	// never suppress Critical findings, while user entries may.
	RepoAllowPaths  []string
	RepoAllowRules  []string
	RepoAllowValues []string
}

// Warning is a merge-time warning (code + message).
type Warning struct {
	Code    string
	Message string
}

// Relaxation is an applied weakening.
type Relaxation struct {
	Key    string
	From   any
	To     any
	Source string
}

// Error is a typed configuration error carrying the offending key path.
type Error struct {
	Path    string
	Message string
}

func (e *Error) Error() string {
	if e.Path == "" {
		return e.Message
	}
	return e.Path + ": " + e.Message
}

// Defaults returns the built-in floor.
func Defaults() Effective {
	return Effective{
		BlockSeverities:    []string{"critical", "high"},
		MinConfidence:      "medium",
		FailClosed:         true,
		Entropy:            true,
		ContextAnalysis:    true,
		ScanCommitMessages: false,
		// Content skipped by a size limit can hide a secret, so treating it as
		// blocking is the default. Only the user layer may turn it off.
		StrictLargeFiles: true,
		MaxCommits:       500,
		MaxPatchBytes:    209715200,
		MaxFileBytes:     2097152,
		MaxLineBytes:     65536,
		IncludePreview:   true,
		WriteLastReport:  true,
		Sources:          []string{"defaults"},
	}
}

// allowedSchema lists every accepted key so unknown keys can be reported with
// their full dotted path.
var allowedSchema = map[string]map[string]bool{
	"policy": {
		"blockSeverities": true,
		"minConfidence":   true,
		"failClosed":      true,
	},
	"detection": {
		"entropy":            true,
		"contextAnalysis":    true,
		"scanCommitMessages": true,
		"strictLargeFiles":   true,
		"maxCommits":         true,
		"maxPatchBytes":      true,
		"maxFileBytes":       true,
		"maxLineBytes":       true,
	},
	"allowlist": {
		"paths":  true,
		"rules":  true,
		"values": true,
	},
	"report": {
		"includePreview":  true,
		"writeLastReport": true,
	},
}

func checkUnknown(raw json.RawMessage, _ string) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return &Error{Message: "must be a JSON object"}
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == "$schema" {
			continue
		}
		schema, known := allowedSchema[k]
		if !known {
			return &Error{Path: k, Message: "unknown configuration key"}
		}
		var block map[string]json.RawMessage
		if err := json.Unmarshal(obj[k], &block); err != nil {
			return &Error{Path: k, Message: "must be a JSON object"}
		}
		subKeys := make([]string, 0, len(block))
		for sk := range block {
			subKeys = append(subKeys, sk)
		}
		sort.Strings(subKeys)
		for _, sk := range subKeys {
			if !schema[sk] {
				return &Error{Path: k + "." + sk, Message: "unknown configuration key"}
			}
		}
	}
	return nil
}

// Parse decodes and validates one configuration layer.
func Parse(data []byte) (*File, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, &Error{Message: "configuration file is empty"}
	}
	if err := checkUnknown(data, ""); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, &Error{Message: err.Error()}
	}
	if dec.More() {
		return nil, &Error{Message: "trailing content after configuration object"}
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

func (f *File) validate() error {
	for _, s := range f.Policy.BlockSeverities {
		if _, ok := severityOrder[strings.ToLower(s)]; !ok {
			return &Error{Path: "policy.blockSeverities", Message: fmt.Sprintf("unknown severity %q", s)}
		}
	}
	if f.Policy.MinConfidence != nil {
		if _, ok := confidenceOrder[strings.ToLower(*f.Policy.MinConfidence)]; !ok {
			return &Error{Path: "policy.minConfidence", Message: fmt.Sprintf("unknown confidence %q", *f.Policy.MinConfidence)}
		}
	}
	for key, val := range map[string]*int64{
		"detection.maxCommits":    f.Detection.MaxCommits,
		"detection.maxPatchBytes": f.Detection.MaxPatchBytes,
		"detection.maxFileBytes":  f.Detection.MaxFileBytes,
		"detection.maxLineBytes":  f.Detection.MaxLineBytes,
	} {
		if val != nil && *val <= 0 {
			return &Error{Path: key, Message: "must be greater than zero"}
		}
	}
	for key, list := range map[string][]string{
		"allowlist.paths":  f.Allowlist.Paths,
		"allowlist.rules":  f.Allowlist.Rules,
		"allowlist.values": f.Allowlist.Values,
	} {
		for _, item := range list {
			if strings.TrimSpace(item) == "" {
				return &Error{Path: key, Message: "entries must not be empty"}
			}
			if strings.ContainsRune(item, 0) {
				return &Error{Path: key, Message: "entries must not contain NUL"}
			}
		}
	}
	return nil
}

// Load reads the effective configuration for a repository.
// repoRoot may be empty when not inside a repository.
func Load(repoRoot string) (*Effective, error) {
	eff := Defaults()
	userPath, err := UserConfigPath()
	if err != nil {
		return nil, err
	}
	if data, err := os.ReadFile(userPath); err == nil {
		f, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", userPath, err)
		}
		mergeUser(&eff, f)
		eff.Sources = append(eff.Sources, "user:"+filepath.ToSlash(userPath))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", userPath, err)
	}
	if repoRoot != "" {
		if entered, ok := findRepoConfig(repoRoot); ok {
			data, err := os.ReadFile(entered)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", entered, err)
			}
			f, err := Parse(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", entered, err)
			}
			mergeRepo(&eff, f, filepath.ToSlash(entered))
			eff.Sources = append(eff.Sources, "repo:.pushshield.json")
		}
	}
	return &eff, nil
}

func findRepoConfig(root string) (string, bool) {
	p := filepath.Join(root, ".pushshield.json")
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p, true
	}
	return "", false
}

func mergeUser(eff *Effective, f *File) {
	if len(f.Policy.BlockSeverities) > 0 {
		next := normalizeSeverities(f.Policy.BlockSeverities)
		removed := diffSeverities(eff.BlockSeverities, next)
		if len(removed) > 0 {
			eff.Relaxations = append(eff.Relaxations, Relaxation{
				Key: "policy.blockSeverities", From: eff.BlockSeverities, To: next, Source: "user",
			})
		}
		eff.BlockSeverities = next
	}
	if f.Policy.MinConfidence != nil {
		next := strings.ToLower(*f.Policy.MinConfidence)
		if confidenceOrder[next] < confidenceOrder[eff.MinConfidence] {
			eff.Relaxations = append(eff.Relaxations, Relaxation{
				Key: "policy.minConfidence", From: eff.MinConfidence, To: next, Source: "user",
			})
		}
		eff.MinConfidence = next
	}
	if f.Policy.FailClosed != nil {
		if !*f.Policy.FailClosed && eff.FailClosed {
			eff.Relaxations = append(eff.Relaxations, Relaxation{
				Key: "policy.failClosed", From: true, To: false, Source: "user",
			})
			eff.FailClosed = false
		}
		if *f.Policy.FailClosed {
			eff.FailClosed = true
		}
	}
	applyDetection(eff, &f.Detection, true)
	eff.AllowPaths = append(eff.AllowPaths, f.Allowlist.Paths...)
	eff.AllowRules = append(eff.AllowRules, f.Allowlist.Rules...)
	eff.AllowValues = append(eff.AllowValues, f.Allowlist.Values...)
	if f.Report.IncludePreview != nil {
		eff.IncludePreview = *f.Report.IncludePreview
	}
	if f.Report.WriteLastReport != nil {
		eff.WriteLastReport = *f.Report.WriteLastReport
	}
}

func mergeRepo(eff *Effective, f *File, source string) {
	// Block severities: union only; any removal attempt is rejected and warned.
	if len(f.Policy.BlockSeverities) > 0 {
		requested := normalizeSeverities(f.Policy.BlockSeverities)
		merged := unionSeverities(eff.BlockSeverities, requested)
		if missing := diffSeverities(requested, merged); len(missing) > 0 {
			eff.warn("repo-relaxation-rejected", fmt.Sprintf(
				"%s attempted to remove blocking severities %v; ignored (repository configuration may only tighten)",
				source, missing))
			eff.RepoRelaxationsRejected = true
		}
		eff.BlockSeverities = merged
	}
	if f.Policy.MinConfidence != nil {
		next := strings.ToLower(*f.Policy.MinConfidence)
		if confidenceOrder[next] > confidenceOrder[eff.MinConfidence] {
			eff.MinConfidence = next
		} else if confidenceOrder[next] < confidenceOrder[eff.MinConfidence] {
			eff.warn("repo-relaxation-rejected", fmt.Sprintf(
				"%s attempted to lower policy.minConfidence to %q; ignored (repository configuration may only tighten)",
				source, next))
			eff.RepoRelaxationsRejected = true
		}
	}
	if f.Policy.FailClosed != nil && !*f.Policy.FailClosed {
		eff.warn("repo-relaxation-rejected", fmt.Sprintf(
			"%s attempted to set policy.failClosed=false; ignored (only user-level configuration may relax fail-closed)",
			source))
		eff.RepoRelaxationsRejected = true
	}
	if f.Policy.FailClosed != nil && *f.Policy.FailClosed {
		eff.FailClosed = true
	}
	applyDetection(eff, &f.Detection, false)
	eff.RepoAllowPaths = append(eff.RepoAllowPaths, f.Allowlist.Paths...)
	eff.RepoAllowRules = append(eff.RepoAllowRules, f.Allowlist.Rules...)
	eff.RepoAllowValues = append(eff.RepoAllowValues, f.Allowlist.Values...)
	// Repository report settings may only tighten.
	if f.Report.IncludePreview != nil && !*f.Report.IncludePreview {
		eff.IncludePreview = false
	}
	if f.Report.WriteLastReport != nil && !*f.Report.WriteLastReport {
		eff.warn("repo-relaxation-rejected", fmt.Sprintf(
			"%s attempted to set report.writeLastReport=false; ignored", source))
		eff.RepoRelaxationsRejected = true
	}
}

func (eff *Effective) warn(code, msg string) {
	eff.Warnings = append(eff.Warnings, Warning{Code: code, Message: msg})
}

func applyDetection(eff *Effective, d *Detection, user bool) {
	if d.Entropy != nil {
		if *d.Entropy {
			eff.Entropy = true
		} else if user {
			eff.Entropy = false
		} else {
			eff.warn("repo-relaxation-rejected", "repository configuration cannot disable detection.entropy; ignored")
			eff.RepoRelaxationsRejected = true
		}
	}
	if d.ContextAnalysis != nil {
		if *d.ContextAnalysis {
			eff.ContextAnalysis = true
		} else if user {
			eff.ContextAnalysis = false
		} else {
			eff.warn("repo-relaxation-rejected", "repository configuration cannot disable detection.contextAnalysis; ignored")
			eff.RepoRelaxationsRejected = true
		}
	}
	if d.ScanCommitMessages != nil {
		eff.ScanCommitMessages = *d.ScanCommitMessages
	}
	if d.StrictLargeFiles != nil {
		if *d.StrictLargeFiles {
			eff.StrictLargeFiles = true
		} else if user {
			if eff.StrictLargeFiles {
				eff.Relaxations = append(eff.Relaxations, Relaxation{
					Key: "detection.strictLargeFiles", From: true, To: false, Source: "user",
				})
			}
			eff.StrictLargeFiles = false
		} else {
			eff.warn("repo-relaxation-rejected", "repository configuration cannot disable detection.strictLargeFiles; ignored (only user-level configuration may allow skipping oversized content)")
			eff.RepoRelaxationsRejected = true
		}
	}
	limits := []struct {
		name string
		src  *int64
		dst  *int64
	}{
		{"detection.maxCommits", d.MaxCommits, &eff.MaxCommits},
		{"detection.maxPatchBytes", d.MaxPatchBytes, &eff.MaxPatchBytes},
		{"detection.maxFileBytes", d.MaxFileBytes, &eff.MaxFileBytes},
		{"detection.maxLineBytes", d.MaxLineBytes, &eff.MaxLineBytes},
	}
	for _, l := range limits {
		if l.src == nil {
			continue
		}
		if *l.src < *l.dst {
			*l.dst = *l.src
		} else if *l.src > *l.dst {
			if user {
				eff.Relaxations = append(eff.Relaxations, Relaxation{
					Key: l.name, From: *l.dst, To: *l.src, Source: "user",
				})
				*l.dst = *l.src
			} else {
				eff.warn("repo-relaxation-rejected", fmt.Sprintf(
					"repository configuration cannot raise %s; ignored", l.name))
				eff.RepoRelaxationsRejected = true
			}
		}
	}
}

func normalizeSeverities(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(s)
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return severityOrder[out[i]] < severityOrder[out[j]] })
	return out
}

func unionSeverities(a, b []string) []string {
	return normalizeSeverities(append(append([]string{}, a...), b...))
}

// diffSeverities returns entries of a not present in b.
func diffSeverities(a, b []string) []string {
	set := map[string]bool{}
	for _, s := range b {
		set[s] = true
	}
	var out []string
	for _, s := range a {
		if !set[s] {
			out = append(out, s)
		}
	}
	return out
}

// UserConfigPath returns the OS-appropriate user configuration file path.
// PUSHSHIELD_CONFIG overrides it (still user-trusted) for tests and packaging.
func UserConfigPath() (string, error) {
	if p := os.Getenv("PUSHSHIELD_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	return filepath.Join(dir, "pushshield", "config.json"), nil
}

// Set writes a single dotted key into the given layer file atomically.
// layerPath is the file to write (user or repo config).
func Set(layerPath, key, value string) error {
	f := &File{}
	if data, err := os.ReadFile(layerPath); err == nil {
		parsed, err := Parse(data)
		if err != nil {
			return err
		}
		f = parsed
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := f.setKey(key, value); err != nil {
		return err
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeAtomic(layerPath, data)
}

func (f *File) setKey(key, value string) error {
	switch key {
	case "policy.minConfidence":
		v := strings.ToLower(value)
		if _, ok := confidenceOrder[v]; !ok {
			return &Error{Path: key, Message: fmt.Sprintf("unknown confidence %q", value)}
		}
		f.Policy.MinConfidence = &v
	case "policy.failClosed":
		b, err := parseBool(value)
		if err != nil {
			return &Error{Path: key, Message: err.Error()}
		}
		f.Policy.FailClosed = &b
	case "policy.blockSeverities":
		list := splitList(value)
		for _, s := range list {
			if _, ok := severityOrder[strings.ToLower(s)]; !ok {
				return &Error{Path: key, Message: fmt.Sprintf("unknown severity %q", s)}
			}
		}
		f.Policy.BlockSeverities = normalizeSeverities(list)
	case "detection.entropy", "detection.contextAnalysis", "detection.scanCommitMessages", "detection.strictLargeFiles":
		b, err := parseBool(value)
		if err != nil {
			return &Error{Path: key, Message: err.Error()}
		}
		switch key {
		case "detection.entropy":
			f.Detection.Entropy = &b
		case "detection.contextAnalysis":
			f.Detection.ContextAnalysis = &b
		case "detection.scanCommitMessages":
			f.Detection.ScanCommitMessages = &b
		case "detection.strictLargeFiles":
			f.Detection.StrictLargeFiles = &b
		}
	case "detection.maxCommits", "detection.maxPatchBytes", "detection.maxFileBytes", "detection.maxLineBytes":
		var n int64
		if _, err := fmt.Sscanf(value, "%d", &n); err != nil || n <= 0 {
			return &Error{Path: key, Message: "must be a positive integer"}
		}
		switch key {
		case "detection.maxCommits":
			f.Detection.MaxCommits = &n
		case "detection.maxPatchBytes":
			f.Detection.MaxPatchBytes = &n
		case "detection.maxFileBytes":
			f.Detection.MaxFileBytes = &n
		case "detection.maxLineBytes":
			f.Detection.MaxLineBytes = &n
		}
	case "allowlist.paths":
		f.Allowlist.Paths = splitList(value)
	case "allowlist.rules":
		f.Allowlist.Rules = splitList(value)
	case "allowlist.values":
		f.Allowlist.Values = splitList(value)
	case "report.includePreview":
		b, err := parseBool(value)
		if err != nil {
			return &Error{Path: key, Message: err.Error()}
		}
		f.Report.IncludePreview = &b
	case "report.writeLastReport":
		b, err := parseBool(value)
		if err != nil {
			return &Error{Path: key, Message: err.Error()}
		}
		f.Report.WriteLastReport = &b
	default:
		return &Error{Path: key, Message: "unknown configuration key"}
	}
	return nil
}

// Get returns the raw value stored in a layer for key, if set.
func (f *File) Get(key string) (string, bool) {
	switch key {
	case "policy.minConfidence":
		if f.Policy.MinConfidence != nil {
			return *f.Policy.MinConfidence, true
		}
	case "policy.failClosed":
		if f.Policy.FailClosed != nil {
			return fmt.Sprintf("%t", *f.Policy.FailClosed), true
		}
	case "policy.blockSeverities":
		if len(f.Policy.BlockSeverities) > 0 {
			return strings.Join(f.Policy.BlockSeverities, ","), true
		}
	case "detection.entropy":
		if f.Detection.Entropy != nil {
			return fmt.Sprintf("%t", *f.Detection.Entropy), true
		}
	case "detection.contextAnalysis":
		if f.Detection.ContextAnalysis != nil {
			return fmt.Sprintf("%t", *f.Detection.ContextAnalysis), true
		}
	case "detection.scanCommitMessages":
		if f.Detection.ScanCommitMessages != nil {
			return fmt.Sprintf("%t", *f.Detection.ScanCommitMessages), true
		}
	case "detection.strictLargeFiles":
		if f.Detection.StrictLargeFiles != nil {
			return fmt.Sprintf("%t", *f.Detection.StrictLargeFiles), true
		}
	case "detection.maxCommits":
		if f.Detection.MaxCommits != nil {
			return fmt.Sprintf("%d", *f.Detection.MaxCommits), true
		}
	case "detection.maxPatchBytes":
		if f.Detection.MaxPatchBytes != nil {
			return fmt.Sprintf("%d", *f.Detection.MaxPatchBytes), true
		}
	case "detection.maxFileBytes":
		if f.Detection.MaxFileBytes != nil {
			return fmt.Sprintf("%d", *f.Detection.MaxFileBytes), true
		}
	case "detection.maxLineBytes":
		if f.Detection.MaxLineBytes != nil {
			return fmt.Sprintf("%d", *f.Detection.MaxLineBytes), true
		}
	case "allowlist.paths":
		if len(f.Allowlist.Paths) > 0 {
			return strings.Join(f.Allowlist.Paths, ","), true
		}
	case "allowlist.rules":
		if len(f.Allowlist.Rules) > 0 {
			return strings.Join(f.Allowlist.Rules, ","), true
		}
	case "allowlist.values":
		if len(f.Allowlist.Values) > 0 {
			return strings.Join(f.Allowlist.Values, ","), true
		}
	case "report.includePreview":
		if f.Report.IncludePreview != nil {
			return fmt.Sprintf("%t", *f.Report.IncludePreview), true
		}
	case "report.writeLastReport":
		if f.Report.WriteLastReport != nil {
			return fmt.Sprintf("%t", *f.Report.WriteLastReport), true
		}
	}
	return "", false
}

// Keys lists every settable configuration key.
func Keys() []string {
	return []string{
		"policy.minConfidence", "policy.failClosed", "policy.blockSeverities",
		"detection.entropy", "detection.contextAnalysis", "detection.scanCommitMessages",
		"detection.strictLargeFiles", "detection.maxCommits", "detection.maxPatchBytes",
		"detection.maxFileBytes", "detection.maxLineBytes",
		"allowlist.paths", "allowlist.rules", "allowlist.values",
		"report.includePreview", "report.writeLastReport",
	}
}

// EffectiveValue returns the resolved value for a key as a display string.
func (eff *Effective) EffectiveValue(key string) (string, bool) {
	switch key {
	case "policy.minConfidence":
		return eff.MinConfidence, true
	case "policy.failClosed":
		return fmt.Sprintf("%t", eff.FailClosed), true
	case "policy.blockSeverities":
		return strings.Join(eff.BlockSeverities, ","), true
	case "detection.entropy":
		return fmt.Sprintf("%t", eff.Entropy), true
	case "detection.contextAnalysis":
		return fmt.Sprintf("%t", eff.ContextAnalysis), true
	case "detection.scanCommitMessages":
		return fmt.Sprintf("%t", eff.ScanCommitMessages), true
	case "detection.strictLargeFiles":
		return fmt.Sprintf("%t", eff.StrictLargeFiles), true
	case "detection.maxCommits":
		return fmt.Sprintf("%d", eff.MaxCommits), true
	case "detection.maxPatchBytes":
		return fmt.Sprintf("%d", eff.MaxPatchBytes), true
	case "detection.maxFileBytes":
		return fmt.Sprintf("%d", eff.MaxFileBytes), true
	case "detection.maxLineBytes":
		return fmt.Sprintf("%d", eff.MaxLineBytes), true
	case "allowlist.paths":
		return strings.Join(eff.AllowPaths, ","), true
	case "allowlist.rules":
		return strings.Join(eff.AllowRules, ","), true
	case "allowlist.values":
		return strings.Join(eff.AllowValues, ","), true
	case "report.includePreview":
		return fmt.Sprintf("%t", eff.IncludePreview), true
	case "report.writeLastReport":
		return fmt.Sprintf("%t", eff.WriteLastReport), true
	}
	return "", false
}

func parseBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("expected a boolean, got %q", v)
}

func splitList(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pushshield-config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		tmp.Close()
		os.Remove(tmpName)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// WriteEffectiveFile writes a full Effective config as a user-layer file.
func WriteEffectiveFile(path string, eff *Effective) error {
	f := &File{
		Policy: Policy{BlockSeverities: eff.BlockSeverities},
		Allowlist: Allowlist{
			Paths:  eff.AllowPaths,
			Rules:  eff.AllowRules,
			Values: eff.AllowValues,
		},
	}
	minC := eff.MinConfidence
	fc := eff.FailClosed
	ent := eff.Entropy
	ctx := eff.ContextAnalysis
	strict := eff.StrictLargeFiles
	prev := eff.IncludePreview
	wlr := eff.WriteLastReport
	mc, mp, mf, ml := eff.MaxCommits, eff.MaxPatchBytes, eff.MaxFileBytes, eff.MaxLineBytes
	f.Policy.MinConfidence = &minC
	f.Policy.FailClosed = &fc
	f.Detection.Entropy = &ent
	f.Detection.ContextAnalysis = &ctx
	f.Detection.StrictLargeFiles = &strict
	f.Detection.MaxCommits = &mc
	f.Detection.MaxPatchBytes = &mp
	f.Detection.MaxFileBytes = &mf
	f.Detection.MaxLineBytes = &ml
	f.Report.IncludePreview = &prev
	f.Report.WriteLastReport = &wlr
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(data, '\n'))
}
