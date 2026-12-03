// Package hook installs, uninstalls and inspects the managed Git pre-push hook.
//
// Install is non-destructive and idempotent: an existing user hook is preserved
// byte-for-byte, chained, and executed first. A modified managed hook is never
// silently overwritten.
package hook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/pushshield/pushshield/internal/gitx"
	"github.com/pushshield/pushshield/internal/report"
)

// ShimFormatVersion is embedded in every generated shim.
const ShimFormatVersion = 1

const shimMarker = "# pushshield-hook-format: 1"

// ChainedName is where a pre-existing hook is preserved.
const ChainedName = "pre-push.pushshield-chained"

// StateFilename is the state file inside <git-dir>/pushshield/.
const StateFilename = "state.json"

// ReportFilename is the last-report filename inside <git-dir>/pushshield/.
const ReportFilename = "last-report.json"

// State is the persisted install record.
type State struct {
	Version     int    `json:"version"`
	EnginePath  string `json:"enginePath"`
	ShimHash    string `json:"shimHash"`
	ChainedHook string `json:"chainedHook,omitempty"`
	ChainedHash string `json:"chainedHash,omitempty"`
	HookPath    string `json:"hookPath"`
	HooksDir    string `json:"hooksDir"`
	InstalledAt string `json:"installedAt"`
}

// InstallResult is the outcome of an install/uninstall operation.
type InstallResult struct {
	Hook       report.HookObject
	Result     string // allowed | error
	ErrCode    string
	ErrMessage string
	ErrDetails string
}

// ErrConflict is a typed hook conflict.
type ErrConflict struct {
	Code    string
	Message string
	Details string
}

func (e *ErrConflict) Error() string { return e.Message }

// Manager performs hook operations for one repository.
type Manager struct {
	Runner     *gitx.Runner
	RepoRoot   string
	GitDir     string
	EnginePath string
	Log        func(string, ...string)
}

func statePath(gitDir string) string {
	return filepath.Join(gitDir, "pushshield", StateFilename)
}

// ReportPath returns the last-report path inside the git dir.
func ReportPath(gitDir string) string {
	return filepath.Join(gitDir, "pushshield", ReportFilename)
}

// LoadState reads persisted state; a missing file is not an error.
func LoadState(gitDir string) (*State, error) {
	data, err := os.ReadFile(statePath(gitDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("state file is corrupt: %w", err)
	}
	if st.Version != 1 {
		return nil, fmt.Errorf("state file has unsupported version %d", st.Version)
	}
	return &st, nil
}

func saveState(gitDir string, st *State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return report.WriteFile(statePath(gitDir), append(data, '\n'))
}

func fileHash(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// HooksDirInfo describes the resolved hooks directory and its source.
type HooksDirInfo struct {
	Dir    string
	Source string
}

// ResolveHooksDir resolves the hooks directory and reports where it came from.
//
// A linked worktree legitimately uses the main repository's hooks directory
// (via the common git dir). That path is outside the worktree root but is still
// Git's own hooks location, so it is classified as "worktree" and treated as
// safe. An arbitrary core.hooksPath outside the repository is not.
func ResolveHooksDir(ctx context.Context, r *gitx.Runner, repoRoot string) (HooksDirInfo, error) {
	dir, err := r.HooksDir(ctx)
	if err != nil {
		return HooksDirInfo{}, err
	}
	info := HooksDirInfo{Dir: dir, Source: "default"}

	configured := false
	if cp, err := r.RunString(ctx, "config", "--get", "core.hooksPath"); err == nil && strings.TrimSpace(cp) != "" {
		configured = true
	}

	gitDir, gdErr := r.RunString(ctx, "rev-parse", "--absolute-git-dir")
	commonRaw, cErr := r.RunString(ctx, "rev-parse", "--git-common-dir")
	common := ""
	if cErr == nil {
		common = commonRaw
		if !filepath.IsAbs(common) {
			common = filepath.Join(repoRoot, common)
		}
		if abs, err := filepath.Abs(common); err == nil {
			common = abs
		}
	}

	linked := gdErr == nil && cErr == nil && filepath.Clean(gitDir) != filepath.Clean(common)
	commonHooks := filepath.Join(common, "hooks")

	switch {
	case within(repoRoot, dir):
		if configured {
			info.Source = "core.hooksPath"
		}
	case linked && common != "" && filepath.Clean(dir) == filepath.Clean(commonHooks):
		info.Source = "worktree"
	default:
		info.Source = "core.hooksPath"
	}
	return info, nil
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

// ShimPathFor returns the pre-push path inside dir.
func ShimPathFor(dir string) string { return filepath.Join(dir, "pre-push") }

// GenerateShim builds the POSIX sh hook body. enginePath is embedded with
// single-quote escaping; no repository-controlled string is interpolated.
func GenerateShim(enginePath string) (string, error) {
	if !filepath.IsAbs(enginePath) {
		return "", fmt.Errorf("engine path must be absolute")
	}
	if strings.ContainsAny(enginePath, "\r\n\x00") {
		return "", fmt.Errorf("engine path contains control characters")
	}
	quoted := "'" + strings.ReplaceAll(enginePath, "'", `'\''`) + "'"
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString(shimMarker + "\n")
	b.WriteString("# Managed by PushShield. Re-run `pushshield install-hook` to refresh.\n")
	b.WriteString("# Do not edit: a modified shim is reported by `pushshield hook status`.\n")
	b.WriteString("set -u\n")
	b.WriteString("PUSHSHIELD_ENGINE=" + quoted + "\n")
	b.WriteString("PUSHSHIELD_HOOK_DIR=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd) || exit 1\n")
	b.WriteString("\n")
	b.WriteString("# 1. Run a pre-existing user hook first, preserving its exit code.\n")
	b.WriteString("if [ -f \"$PUSHSHIELD_HOOK_DIR/" + ChainedName + "\" ]; then\n")
	// Prefer direct execution so a hook with a non-sh shebang (python, node,
	// ruby, ...) uses its declared interpreter. Fall back to sh only when the
	// exec bit is missing (Git for Windows, archive restores).
	b.WriteString("  if [ -x \"$PUSHSHIELD_HOOK_DIR/" + ChainedName + "\" ]; then\n")
	b.WriteString("    \"$PUSHSHIELD_HOOK_DIR/" + ChainedName + "\" \"$@\" || exit $?\n")
	b.WriteString("  else\n")
	b.WriteString("    /bin/sh \"$PUSHSHIELD_HOOK_DIR/" + ChainedName + "\" \"$@\" || exit $?\n")
	b.WriteString("  fi\n")
	b.WriteString("fi\n")
	b.WriteString("\n")
	b.WriteString("# 2. Fail closed when the engine is missing or not executable.\n")
	b.WriteString("if [ ! -x \"$PUSHSHIELD_ENGINE\" ]; then\n")
	b.WriteString("  echo \"pushshield: scanner not found at $PUSHSHIELD_ENGINE\" >&2\n")
	b.WriteString("  echo \"pushshield: push blocked. Reinstall or update the PushShield extension.\" >&2\n")
	b.WriteString("  echo \"pushshield: to remove this hook: pushshield uninstall-hook\" >&2\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")
	b.WriteString("\n")
	b.WriteString("# 3. Scan exactly what is being pushed. Only exit 0 allows the push.\n")
	b.WriteString("\"$PUSHSHIELD_ENGINE\" scan --hook --remote=\"${1:-origin}\" --json || {\n")
	b.WriteString("  status=$?\n")
	b.WriteString("  if [ \"$status\" -eq 1 ]; then\n")
	b.WriteString("    echo \"pushshield: push blocked by PushShield.\" >&2\n")
	b.WriteString("  else\n")
	b.WriteString("    echo \"pushshield: push blocked: scanner failed (exit $status).\" >&2\n")
	b.WriteString("  fi\n")
	b.WriteString("  echo \"pushshield: fix the finding above, or bypass with 'git push --no-verify' (not recommended).\" >&2\n")
	b.WriteString("  exit \"$status\"\n")
	b.WriteString("}\n")
	b.WriteString("exit 0\n")
	return b.String(), nil
}

// lockTimeout bounds waiting for a concurrent install/uninstall.
const lockTimeout = 5 * time.Second

// withInstallLock serializes hook mutations across processes. Two concurrent
// installs otherwise race on the atomic rename (Windows reports access denied
// when the destination is being replaced) and on the shared state file.
func withInstallLock(gitDir string, fn func() error) error {
	dir := filepath.Join(gitDir, "pushshield")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lock := filepath.Join(dir, "install.lock")
	deadline := time.Now().Add(lockTimeout)
	for {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			defer os.Remove(lock)
			return fn()
		}
		// Windows reports the O_EXCL create against a file that another
		// process is concurrently deleting as access-denied, not as
		// "already exists". Both mean contention, not a broken lock.
		if !errors.Is(err, os.ErrExist) && !(runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission)) {
			return err
		}
		// A crashed process must not leave protection permanently unmanageable.
		if st, statErr := os.Stat(lock); statErr == nil && time.Since(st.ModTime()) > 30*time.Second {
			_ = os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return &ErrConflict{
				Code:    "E_HOOK_CONFLICT",
				Message: "another PushShield hook operation is in progress",
				Details: "Wait for the other install or uninstall to finish, then retry.",
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Install installs or refreshes the managed hook.
func (m *Manager) Install(ctx context.Context, force bool, explicitHooksDir string) (*InstallResult, error) {
	var res *InstallResult
	err := withInstallLock(m.GitDir, func() error {
		var inner error
		res, inner = m.install(ctx, force, explicitHooksDir)
		return inner
	})
	return res, err
}

func (m *Manager) install(ctx context.Context, force bool, explicitHooksDir string) (*InstallResult, error) {
	info, err := ResolveHooksDir(ctx, m.Runner, m.RepoRoot)
	if err != nil {
		return nil, err
	}
	if explicitHooksDir != "" {
		abs, err := filepath.Abs(explicitHooksDir)
		if err != nil {
			return nil, err
		}
		info.Dir = abs
		if info.Source == "" {
			info.Source = "core.hooksPath"
		}
	} else if !within(m.RepoRoot, info.Dir) && info.Source != "worktree" {
		return nil, &ErrConflict{
			Code:    "E_HOOK_UNSAFE_PATH",
			Message: "core.hooksPath resolves outside the repository",
			Details: "Refusing to write outside the project. Review the path and re-run with --hook-path=<dir> to acknowledge it.",
		}
	}
	if err := os.MkdirAll(info.Dir, 0o755); err != nil {
		return nil, err
	}

	shimPath := ShimPathFor(info.Dir)
	chainedPath := filepath.Join(info.Dir, ChainedName)
	state, err := LoadState(m.GitDir)
	if err != nil {
		return nil, err
	}
	shim, err := GenerateShim(m.EnginePath)
	if err != nil {
		return nil, err
	}
	shimHash := hashString(shim)

	res := &InstallResult{Result: report.ResultAllowed}
	hookObj := report.HookObject{Path: shimPath, HooksPathSource: info.Source, Warnings: []string{}}

	existing := false
	var existingData []byte
	if _, err := os.Lstat(shimPath); err == nil {
		existing = true
		existingData, err = os.ReadFile(shimPath)
		if err != nil {
			return nil, err
		}
	}
	if existing {
		managed := strings.Contains(string(existingData), shimMarker)
		if !managed {
			// Preserve the user hook byte-for-byte and chain it.
			if _, err := os.Lstat(chainedPath); err == nil {
				return nil, &ErrConflict{
					Code:    "E_HOOK_CONFLICT",
					Message: "both pre-push and " + ChainedName + " exist",
					Details: "Move one aside after reviewing them, then re-run install-hook.",
				}
			}
			if err := os.Rename(shimPath, chainedPath); err != nil {
				return nil, err
			}
			hookObj.PreviousHookDetected = true
			chained := ChainedName
			hookObj.ChainedHook = &chained
			hookObj.Warnings = append(hookObj.Warnings, "Existing pre-push hook was preserved and chained.")
			state = &State{Version: 1}
			state.ChainedHook = ChainedName
			if h, err := fileHash(chainedPath); err == nil {
				state.ChainedHash = h
			}
		} else {
			current := hashString(string(existingData))
			if !force {
				switch {
				case state != nil && state.ShimHash != "" && current != state.ShimHash:
					return nil, &ErrConflict{
						Code:    "E_HOOK_CONFLICT",
						Message: "the managed pre-push hook has been modified",
						Details: "Review " + shimPath + ", then re-run install-hook --force to replace it.",
					}
				case (state == nil || state.ShimHash == "") && current != shimHash:
					// The state file is missing or incomplete and the hook no
					// longer matches what PushShield would generate. Never
					// silently overwrite it: the user may have customized it.
					return nil, &ErrConflict{
						Code:    "E_HOOK_CONFLICT",
						Message: "the managed pre-push hook has no matching install state",
						Details: "Review " + shimPath + ", then re-run install-hook --force to repair it.",
					}
				}
			}
			if state != nil && state.ChainedHook != "" {
				hookObj.ChainedHook = &state.ChainedHook
				hookObj.PreviousHookDetected = true
			}
		}
	} else if state != nil && state.ChainedHook != "" {
		// Shim was deleted but a chained hook is recorded; restore chain intent.
		if _, err := os.Lstat(chainedPath); err == nil {
			hookObj.ChainedHook = &state.ChainedHook
			hookObj.PreviousHookDetected = true
		}
	}

	if state == nil {
		state = &State{Version: 1}
	}

	if existing && string(existingData) == shim && state.EnginePath == m.EnginePath && state.HookPath == shimPath {
		hookObj.State = "unchanged"
		hookObj.Managed = true
		res.Hook = hookObj
		return res, nil
	}

	// Write the shim atomically, then the executable bit.
	if err := writeExecutable(shimPath, []byte(shim)); err != nil {
		return nil, err
	}
	state.EnginePath = m.EnginePath
	state.ShimHash = shimHash
	state.HookPath = shimPath
	state.HooksDir = info.Dir
	state.InstalledAt = time.Now().UTC().Format(time.RFC3339)
	if state.ChainedHook != "" {
		if h, err := fileHash(chainedPath); err == nil {
			state.ChainedHash = h
		}
	}
	if err := saveState(m.GitDir, state); err != nil {
		return nil, err
	}
	hookObj.Managed = true
	if existing {
		hookObj.State = "updated"
	} else {
		hookObj.State = "installed"
	}
	res.Hook = hookObj
	return res, nil
}

func hashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeExecutable(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".pre-push-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		tmp.Close()
		os.Remove(name)
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o755); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Uninstall removes only a verified managed hook and restores a chained one.
func (m *Manager) Uninstall(ctx context.Context) (*InstallResult, error) {
	var res *InstallResult
	err := withInstallLock(m.GitDir, func() error {
		var inner error
		res, inner = m.uninstall(ctx)
		return inner
	})
	return res, err
}

func (m *Manager) uninstall(ctx context.Context) (*InstallResult, error) {
	info, err := ResolveHooksDir(ctx, m.Runner, m.RepoRoot)
	if err != nil {
		return nil, err
	}
	state, err := LoadState(m.GitDir)
	if err != nil {
		return nil, err
	}
	shimPath := filepath.Clean(filepath.Join(info.Dir, "pre-push"))
	if state != nil && state.HookPath != "" {
		shimPath = state.HookPath
	}
	chainedPath := filepath.Join(filepath.Dir(shimPath), ChainedName)

	res := &InstallResult{Result: report.ResultAllowed}
	hookObj := report.HookObject{Path: shimPath, HooksPathSource: info.Source, Warnings: []string{}}

	if _, err := os.Lstat(shimPath); errors.Is(err, os.ErrNotExist) {
		hookObj.State = "not-installed"
		res.Hook = hookObj
		return res, nil
	}
	data, err := os.ReadFile(shimPath)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(string(data), shimMarker) {
		return nil, &ErrConflict{
			Code:    "E_HOOK_CONFLICT",
			Message: "pre-push is not a PushShield-managed hook",
			Details: "Refusing to remove a hook PushShield did not install.",
		}
	}
	current := hashString(string(data))
	if state == nil || state.ShimHash == "" || current != state.ShimHash {
		return nil, &ErrConflict{
			Code:    "E_HOOK_CONFLICT",
			Message: "the managed pre-push hook has been modified",
			Details: "Refusing to remove a modified hook. Restore it from version control or delete it manually after review.",
		}
	}
	if err := os.Remove(shimPath); err != nil {
		return nil, err
	}
	hookObj.Managed = true
	if state.ChainedHook != "" {
		if _, err := os.Lstat(chainedPath); err == nil {
			restore := filepath.Join(filepath.Dir(shimPath), "pre-push")
			if err := os.Rename(chainedPath, restore); err != nil {
				return nil, err
			}
			hookObj.ChainedHook = &state.ChainedHook
			hookObj.PreviousHookDetected = true
			hookObj.Warnings = append(hookObj.Warnings, "Restored the previously chained pre-push hook.")
		}
	}
	_ = os.Remove(statePath(m.GitDir))
	hookObj.State = "removed"
	res.Hook = hookObj
	return res, nil
}

// Status describes the current install state.
func (m *Manager) Status(ctx context.Context) (*report.HookObject, bool, error) {
	info, err := ResolveHooksDir(ctx, m.Runner, m.RepoRoot)
	if err != nil {
		return nil, false, err
	}
	state, err := LoadState(m.GitDir)
	if err != nil {
		return nil, false, err
	}
	hookObj := &report.HookObject{HooksPathSource: info.Source, Warnings: []string{}}
	shimPath := filepath.Join(info.Dir, "pre-push")
	if state != nil && state.HookPath != "" {
		shimPath = state.HookPath
	}
	hookObj.Path = shimPath

	data, err := os.ReadFile(shimPath)
	if errors.Is(err, os.ErrNotExist) {
		hookObj.State = "not-installed"
		return hookObj, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !strings.Contains(string(data), shimMarker) {
		hookObj.State = "not-installed"
		hookObj.Warnings = append(hookObj.Warnings, "pre-push exists but is not managed by PushShield.")
		return hookObj, false, nil
	}
	hookObj.Managed = true
	hookObj.State = "installed"
	if state == nil {
		hookObj.Warnings = append(hookObj.Warnings, "Managed hook present but state file is missing; run install-hook --force to repair.")
		return hookObj, true, nil
	}
	if state.ChainedHook != "" {
		hookObj.ChainedHook = &state.ChainedHook
		hookObj.PreviousHookDetected = true
	}
	if hashString(string(data)) != state.ShimHash {
		hookObj.Warnings = append(hookObj.Warnings, "The managed hook has been modified since installation.")
	}
	if _, err := os.Stat(state.EnginePath); err != nil {
		hookObj.Warnings = append(hookObj.Warnings, "The scanner binary recorded in the hook is missing: "+state.EnginePath)
	}
	return hookObj, true, nil
}
