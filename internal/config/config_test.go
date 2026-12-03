package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDefaults(t *testing.T) {
	eff := Defaults()
	if eff.MinConfidence != "medium" || !eff.FailClosed {
		t.Fatalf("unexpected defaults: %+v", eff)
	}
	if len(eff.BlockSeverities) != 2 {
		t.Fatalf("default block severities = %v", eff.BlockSeverities)
	}
	if eff.MaxCommits != 500 || eff.MaxPatchBytes != 209715200 {
		t.Fatalf("unexpected limit defaults: %+v", eff)
	}
	if !eff.StrictLargeFiles {
		t.Fatal("strictLargeFiles must default to true so skipped content fails closed")
	}
}

func TestRepoCannotDisableStrictLargeFiles(t *testing.T) {
	userDir := t.TempDir()
	t.Setenv("PUSHSHIELD_CONFIG", filepath.Join(userDir, "config.json"))
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".pushshield.json"), `{"detection":{"strictLargeFiles":false}}`)
	eff, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if !eff.StrictLargeFiles {
		t.Fatal("repository configuration must not disable strictLargeFiles")
	}
	if !eff.RepoRelaxationsRejected {
		t.Fatal("the rejected relaxation must be recorded")
	}
}

func TestUserStrictLargeFilesOptOutIsRecorded(t *testing.T) {
	dir := t.TempDir()
	userCfg := filepath.Join(dir, "config.json")
	t.Setenv("PUSHSHIELD_CONFIG", userCfg)
	writeFile(t, userCfg, `{"detection":{"strictLargeFiles":false}}`)
	eff, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if eff.StrictLargeFiles {
		t.Fatal("user opt-out was not applied")
	}
	found := false
	for _, r := range eff.Relaxations {
		if r.Key == "detection.strictLargeFiles" && r.Source == "user" {
			found = true
		}
	}
	if !found {
		t.Fatalf("user opt-out must be recorded as a relaxation: %+v", eff.Relaxations)
	}
}

func TestUnknownKeyReportsPath(t *testing.T) {
	_, err := Parse([]byte(`{"policy":{"minConfidance":"high"}}`))
	var ce *Error
	if !errors.As(err, &ce) {
		t.Fatalf("expected config.Error, got %v", err)
	}
	if ce.Path != "policy.minConfidance" {
		t.Fatalf("path = %q, want policy.minConfidance", ce.Path)
	}
}

func TestRepoMayOnlyTighten(t *testing.T) {
	userDir := t.TempDir()
	t.Setenv("PUSHSHIELD_CONFIG", filepath.Join(userDir, "config.json"))
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".pushshield.json"), `{
	  "policy": {"blockSeverities": ["critical"], "minConfidence": "low", "failClosed": false},
	  "detection": {"maxCommits": 100000, "entropy": false}
	}`)
	eff, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if !eff.FailClosed {
		t.Fatal("repository config must not disable failClosed")
	}
	if eff.MinConfidence != "medium" {
		t.Fatalf("repository config lowered the confidence floor: %s", eff.MinConfidence)
	}
	if len(eff.BlockSeverities) != 2 {
		t.Fatalf("repository config removed blocking severities: %v", eff.BlockSeverities)
	}
	if eff.MaxCommits != 500 {
		t.Fatalf("repository config raised maxCommits: %d", eff.MaxCommits)
	}
	if !eff.Entropy {
		t.Fatal("repository config disabled entropy")
	}
	if len(eff.Warnings) == 0 {
		t.Fatal("rejected repository relaxations must be warned about")
	}
	for _, w := range eff.Warnings {
		if w.Code != "repo-relaxation-rejected" {
			t.Fatalf("unexpected warning code %q", w.Code)
		}
	}
	if len(eff.Relaxations) != 0 {
		t.Fatalf("no relaxation may be attributed to a repository: %v", eff.Relaxations)
	}
}

func TestRepoTighteningApplied(t *testing.T) {
	userDir := t.TempDir()
	t.Setenv("PUSHSHIELD_CONFIG", filepath.Join(userDir, "config.json"))
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".pushshield.json"), `{
	  "policy": {"blockSeverities": ["medium"], "minConfidence": "high"},
	  "detection": {"maxCommits": 50, "strictLargeFiles": true}
	}`)
	eff, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if eff.MinConfidence != "high" {
		t.Fatalf("repo tightening not applied: %s", eff.MinConfidence)
	}
	if len(eff.BlockSeverities) != 3 {
		t.Fatalf("repo severities should be unioned: %v", eff.BlockSeverities)
	}
	if eff.MaxCommits != 50 {
		t.Fatalf("repo limit reduction not applied: %d", eff.MaxCommits)
	}
	if !eff.StrictLargeFiles {
		t.Fatal("repo strictLargeFiles not applied")
	}
	if len(eff.Relaxations) != 0 {
		t.Fatal("tightening is not a relaxation")
	}
}

func TestUserMayRelax(t *testing.T) {
	dir := t.TempDir()
	userCfg := filepath.Join(dir, "config.json")
	t.Setenv("PUSHSHIELD_CONFIG", userCfg)
	writeFile(t, userCfg, `{
	  "policy": {"failClosed": false, "minConfidence": "low"},
	  "detection": {"maxCommits": 5000}
	}`)
	eff, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if eff.FailClosed {
		t.Fatal("user config should be able to relax failClosed")
	}
	if eff.MinConfidence != "low" {
		t.Fatalf("user minConfidence = %s", eff.MinConfidence)
	}
	if eff.MaxCommits != 5000 {
		t.Fatalf("user maxCommits = %d", eff.MaxCommits)
	}
	found := 0
	for _, r := range eff.Relaxations {
		if r.Source != "user" {
			t.Fatalf("relaxation source = %q, want user", r.Source)
		}
		found++
	}
	if found < 3 {
		t.Fatalf("expected 3 recorded relaxations, got %d", found)
	}
}

func TestInvalidValues(t *testing.T) {
	cases := []string{
		`{"policy":{"blockSeverities":["severe"]}}`,
		`{"policy":{"minConfidence":"sometimes"}}`,
		`{"detection":{"maxCommits":0}}`,
		`{"allowlist":{"paths":[""]}}`,
		`{"policy":{"minConfidence":"high"},"unknown":{}}`,
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c)); err == nil {
			t.Errorf("expected error for %s", c)
		}
	}
}

func TestSetRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := Set(path, "policy.minConfidence", "high"); err != nil {
		t.Fatal(err)
	}
	if err := Set(path, "allowlist.paths", "docs/**,testdata/**"); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %v, want 0600", st.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if f.Policy.MinConfidence == nil || *f.Policy.MinConfidence != "high" {
		t.Fatal("set did not persist minConfidence")
	}
	if len(f.Allowlist.Paths) != 2 {
		t.Fatalf("allowlist paths = %v", f.Allowlist.Paths)
	}
	if err := Set(path, "policy.nope", "x"); err == nil {
		t.Fatal("unknown key must be rejected")
	}
}

func TestSetRejectsBadKeyValue(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := Set(path, "policy.minConfidence", "nope"); err == nil {
		t.Fatal("invalid enum value must be rejected")
	}
	if err := Set(path, "detection.maxCommits", "-1"); err == nil {
		t.Fatal("negative limit must be rejected")
	}
}

func TestRepoLimitRaisesRejectedLoweringApplied(t *testing.T) {
	userDir := t.TempDir()
	t.Setenv("PUSHSHIELD_CONFIG", filepath.Join(userDir, "config.json"))
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".pushshield.json"), `{
	  "detection": {"maxPatchBytes": 999999999, "maxFileBytes": 1024, "maxLineBytes": 2048}
	}`)
	eff, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if eff.MaxPatchBytes != 209715200 {
		t.Fatalf("repo raised maxPatchBytes: %d", eff.MaxPatchBytes)
	}
	if eff.MaxFileBytes != 1024 || eff.MaxLineBytes != 2048 {
		t.Fatalf("repo lowering not applied: file=%d line=%d", eff.MaxFileBytes, eff.MaxLineBytes)
	}
	rejected := 0
	for _, w := range eff.Warnings {
		if w.Code == "repo-relaxation-rejected" {
			rejected++
		}
	}
	if rejected != 1 || !eff.RepoRelaxationsRejected {
		t.Fatalf("expected one rejected relaxation, got %d (%+v)", rejected, eff.Warnings)
	}
}

func TestRepoCannotDisableContextAnalysisOrPreviewTightening(t *testing.T) {
	userDir := t.TempDir()
	t.Setenv("PUSHSHIELD_CONFIG", filepath.Join(userDir, "config.json"))
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".pushshield.json"), `{
	  "detection": {"contextAnalysis": false},
	  "report": {"includePreview": false, "writeLastReport": false}
	}`)
	eff, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if !eff.ContextAnalysis {
		t.Fatal("repository disabled context analysis")
	}
	if eff.IncludePreview {
		t.Fatal("repository includePreview=false should tighten")
	}
	if !eff.WriteLastReport {
		t.Fatal("repository disabled writeLastReport")
	}
	if !eff.RepoRelaxationsRejected {
		t.Fatal("relaxation rejection not recorded")
	}
}

func TestRepoAllowlistFlag(t *testing.T) {
	userDir := t.TempDir()
	t.Setenv("PUSHSHIELD_CONFIG", filepath.Join(userDir, "config.json"))
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".pushshield.json"), `{
	  "allowlist": {"rules": ["generic-secret-assignment"], "paths": ["docs/**"]}
	}`)
	eff, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(eff.RepoAllowRules) != 1 || len(eff.RepoAllowPaths) != 1 {
		t.Fatal("repository allowlist entries were not tracked separately")
	}
	if len(eff.AllowRules) != 0 || len(eff.AllowPaths) != 0 {
		t.Fatalf("repo allowlist leaked into the user layer: %+v", eff)
	}
}

func TestParseRejectsMalformedDocuments(t *testing.T) {
	cases := []string{
		"",
		"   ",
		"{",
		`{"policy":{}} trailing`,
		`[]`,
		`{"policy":{"minConfidence":"high"}}{"policy":{}}`,
		`{"policy":{"blockSeverities":["critical","critical"]}}`,
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c)); err == nil {
			// Duplicate severities are normalized, not rejected; that is fine.
			if c == `{"policy":{"blockSeverities":["critical","critical"]}}` {
				continue
			}
			t.Errorf("expected error for %q", c)
		}
	}
}

func TestParseRejectsNULInAllowlist(t *testing.T) {
	if _, err := Parse([]byte("{\"allowlist\":{\"paths\":[\"a\\u0000b\"]}}")); err == nil {
		t.Fatal("NUL in allowlist entry must be rejected")
	}
}

func TestParseNormalizesSeverityCase(t *testing.T) {
	f, err := Parse([]byte(`{"policy":{"blockSeverities":["CRITICAL","High","high"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	eff := Defaults()
	mergeUser(&eff, f)
	if len(eff.BlockSeverities) != 2 {
		t.Fatalf("expected deduplicated severities, got %v", eff.BlockSeverities)
	}
	if eff.BlockSeverities[0] != "high" || eff.BlockSeverities[1] != "critical" {
		t.Fatalf("unexpected order: %v", eff.BlockSeverities)
	}
}
