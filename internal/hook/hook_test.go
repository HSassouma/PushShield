package hook

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pushshield/pushshield/internal/gitx"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRepo(t *testing.T) (root string, runner *gitx.Runner, repo *gitx.Repo) {
	t.Helper()
	root = t.TempDir()
	runGit(t, root, "init")
	runGit(t, root, "config", "user.email", "test@example.com")
	runGit(t, root, "config", "user.name", "test")
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-m", "init")
	runner, err := gitx.New(root)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	repo, err = gitx.Discover(context.Background(), runner)
	if err != nil {
		t.Fatal(err)
	}
	return root, runner, repo
}

func newManager(t *testing.T, root string, runner *gitx.Runner, repo *gitx.Repo, engine string) *Manager {
	t.Helper()
	if engine == "" {
		engine = filepath.Join(t.TempDir(), "pushshield-engine")
		if err := os.WriteFile(engine, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &Manager{Runner: runner, RepoRoot: root, GitDir: repo.GitDir, EnginePath: engine}
}

func TestGenerateShimShapeAndEscaping(t *testing.T) {
	engine := filepath.Join(t.TempDir(), "it's-an-engine")
	shim, err := GenerateShim(engine)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"#!/bin/sh",
		shimMarker,
		"PUSHSHIELD_ENGINE='",
		`'\''`,
		"if [ -x \"$PUSHSHIELD_HOOK_DIR/" + ChainedName + "\" ]; then",
		"\"$PUSHSHIELD_HOOK_DIR/" + ChainedName + "\" \"$@\" || exit $?",
		"/bin/sh \"$PUSHSHIELD_HOOK_DIR/" + ChainedName + "\" \"$@\" || exit $?",
		"if [ ! -x \"$PUSHSHIELD_ENGINE\" ]; then",
		`"$PUSHSHIELD_ENGINE" scan --hook --remote="${1:-origin}" --json`,
	} {
		if !strings.Contains(shim, want) {
			t.Errorf("shim missing %q\n%s", want, shim)
		}
	}
	if _, err := GenerateShim("relative/path"); err == nil {
		t.Fatal("relative engine path must be rejected")
	}
	if _, err := GenerateShim("C:\\bad\npath"); err == nil {
		t.Fatal("control characters must be rejected")
	}
}

func TestInstallFreshIdempotentAndStatus(t *testing.T) {
	root, runner, repo := newRepo(t)
	m := newManager(t, root, runner, repo, "")
	ctx := context.Background()

	res, err := m.Install(ctx, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Hook.State != "installed" || !res.Hook.Managed {
		t.Fatalf("unexpected install result: %+v", res.Hook)
	}
	if _, err := os.Stat(res.Hook.Path); err != nil {
		t.Fatalf("hook not written: %v", err)
	}

	res, err = m.Install(ctx, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Hook.State != "unchanged" {
		t.Fatalf("reinstall should be unchanged, got %q", res.Hook.State)
	}

	status, installed, err := m.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !installed || status.State != "installed" || len(status.Warnings) != 0 {
		t.Fatalf("unexpected status: %+v installed=%v", status, installed)
	}
}

func TestInstallPreservesUserHookByteForByteAndRestores(t *testing.T) {
	root, runner, repo := newRepo(t)
	m := newManager(t, root, runner, repo, "")
	ctx := context.Background()
	hooksDir, err := runner.HooksDir(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	original := "#!/bin/sh\n# user hook\nexit 0\n"
	shimPath := filepath.Join(hooksDir, "pre-push")
	if err := os.WriteFile(shimPath, []byte(original), 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := m.Install(ctx, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Hook.PreviousHookDetected || res.Hook.ChainedHook == nil || *res.Hook.ChainedHook != ChainedName {
		t.Fatalf("user hook not chained: %+v", res.Hook)
	}
	chained, err := os.ReadFile(filepath.Join(hooksDir, ChainedName))
	if err != nil {
		t.Fatal(err)
	}
	if string(chained) != original {
		t.Fatalf("chained hook changed:\n%q\nwant\n%q", chained, original)
	}

	res, err = m.Uninstall(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Hook.State != "removed" {
		t.Fatalf("unexpected uninstall state: %+v", res.Hook)
	}
	restored, err := os.ReadFile(shimPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != original {
		t.Fatalf("restored hook differs:\n%q\nwant\n%q", restored, original)
	}
}

func TestInstallRefusesModifiedManagedHook(t *testing.T) {
	root, runner, repo := newRepo(t)
	m := newManager(t, root, runner, repo, "")
	ctx := context.Background()
	res, err := m.Install(ctx, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(res.Hook.Path, append([]byte("# modified\n"), mustRead(t, res.Hook.Path)...), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err = m.Install(ctx, false, "")
	var conflict *ErrConflict
	if !errors.As(err, &conflict) || conflict.Code != "E_HOOK_CONFLICT" {
		t.Fatalf("expected E_HOOK_CONFLICT, got %v", err)
	}

	if _, err := m.Install(ctx, true, ""); err != nil {
		t.Fatalf("--force should repair: %v", err)
	}
}

func TestInstallRefusesModifiedHookWhenStateMissing(t *testing.T) {
	root, runner, repo := newRepo(t)
	m := newManager(t, root, runner, repo, "")
	ctx := context.Background()
	res, err := m.Install(ctx, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(res.Hook.Path, append([]byte("# user customization\n"), mustRead(t, res.Hook.Path)...), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(statePath(repo.GitDir)); err != nil {
		t.Fatal(err)
	}

	_, err = m.Install(ctx, false, "")
	var conflict *ErrConflict
	if !errors.As(err, &conflict) || conflict.Code != "E_HOOK_CONFLICT" {
		t.Fatalf("expected conflict when state is missing and hook was modified, got %v", err)
	}
	after := mustRead(t, res.Hook.Path)
	if !strings.Contains(string(after), "# user customization") {
		t.Fatal("modified hook was overwritten without --force")
	}
}

func TestInstallAdoptsUnmodifiedHookWhenStateMissing(t *testing.T) {
	root, runner, repo := newRepo(t)
	m := newManager(t, root, runner, repo, "")
	ctx := context.Background()
	res, err := m.Install(ctx, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(statePath(repo.GitDir)); err != nil {
		t.Fatal(err)
	}
	res, err = m.Install(ctx, false, "")
	if err != nil {
		t.Fatalf("unmodified managed hook should be adopted: %v", err)
	}
	if res.Hook.State != "updated" {
		t.Fatalf("unexpected state %q", res.Hook.State)
	}
	if _, err := os.Stat(statePath(repo.GitDir)); err != nil {
		t.Fatalf("state was not repaired: %v", err)
	}
}

func TestInstallRejectsHooksPathOutsideRepository(t *testing.T) {
	root, runner, repo := newRepo(t)
	outside := t.TempDir()
	runGit(t, root, "config", "core.hooksPath", outside)
	m := newManager(t, root, runner, repo, "")

	_, err := m.Install(context.Background(), false, "")
	var conflict *ErrConflict
	if !errors.As(err, &conflict) || conflict.Code != "E_HOOK_UNSAFE_PATH" {
		t.Fatalf("expected E_HOOK_UNSAFE_PATH, got %v", err)
	}

	if _, err := m.Install(context.Background(), false, outside); err != nil {
		t.Fatalf("explicit --hook-path should be accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "pre-push")); err != nil {
		t.Fatalf("hook not installed in explicit path: %v", err)
	}
}

func TestLinkedWorktreeUsesCommonHooksDir(t *testing.T) {
	root, _, repo := newRepo(t)
	linked := filepath.Join(filepath.Dir(root), filepath.Base(root)+"-linked")
	runGit(t, root, "worktree", "add", linked, "-b", "linked")
	runner, err := gitx.New(linked)
	if err != nil {
		t.Fatal(err)
	}
	linkedRepo, err := gitx.Discover(context.Background(), runner)
	if err != nil {
		t.Fatal(err)
	}
	info, err := ResolveHooksDir(context.Background(), runner, linkedRepo.Root)
	if err != nil {
		t.Fatal(err)
	}
	if info.Source != "worktree" {
		t.Fatalf("expected worktree source, got %q (%s)", info.Source, info.Dir)
	}
	m := newManager(t, linked, runner, linkedRepo, "")
	res, err := m.Install(context.Background(), false, "")
	if err != nil {
		t.Fatalf("install in linked worktree: %v", err)
	}
	if res.Hook.HooksPathSource != "worktree" {
		t.Fatalf("unexpected source %q", res.Hook.HooksPathSource)
	}
	want := filepath.Join(repo.CommonDir, "hooks", "pre-push")
	if filepath.Clean(res.Hook.Path) != filepath.Clean(want) {
		t.Fatalf("hook path = %s, want %s", res.Hook.Path, want)
	}
}

func TestUninstallRefusesUnmanagedHook(t *testing.T) {
	root, runner, repo := newRepo(t)
	hooksDir, err := runner.HooksDir(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-push"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := newManager(t, root, runner, repo, "")
	_, err = m.Uninstall(context.Background())
	var conflict *ErrConflict
	if !errors.As(err, &conflict) || conflict.Code != "E_HOOK_CONFLICT" {
		t.Fatalf("expected E_HOOK_CONFLICT, got %v", err)
	}
}

func TestShimRunsChainedHookFirstAndPreservesExit(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	root, runner, repo := newRepo(t)
	m := newManager(t, root, runner, repo, "")
	ctx := context.Background()
	hooksDir, err := runner.HooksDir(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "chained-ran")
	// POSIX sh treats backslashes as escapes, so the path must be quoted and
	// use forward slashes even when the test runs on Windows.
	shMarker := "'" + strings.ReplaceAll(filepath.ToSlash(marker), "'", `'\''`) + "'"
	userHook := "#!/bin/sh\necho ran > " + shMarker + "\nexit 7\n"
	if err := os.WriteFile(filepath.Join(hooksDir, "pre-push"), []byte(userHook), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := m.Install(ctx, false, "")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, res.Hook.Path)
	cmd.Dir = root
	out, runErr := cmd.CombinedOutput()
	if runErr == nil {
		t.Fatalf("shim should propagate chained exit 7; output: %s", out)
	}
	var ee *exec.ExitError
	if !errors.As(runErr, &ee) || ee.ExitCode() != 7 {
		t.Fatalf("expected exit 7, got %v (%s)", runErr, out)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("chained hook did not run: %v", err)
	}
}

func TestShimFailsClosedWhenEngineMissing(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The shim is POSIX sh; Git for Windows supplies it but plain Windows
		// test runs may not have sh on PATH. Covered on Unix runners.
		if _, err := exec.LookPath("sh"); err != nil {
			t.Skip("sh not available")
		}
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	root, runner, repo := newRepo(t)
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	m := newManager(t, root, runner, repo, missing)
	res, err := m.Install(context.Background(), false, "")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, res.Hook.Path)
	cmd.Dir = root
	out, runErr := cmd.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(runErr, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("missing engine must fail closed with exit 1, got %v (%s)", runErr, out)
	}
	if !strings.Contains(string(out), "scanner not found") {
		t.Fatalf("expected scanner-not-found message, got %s", out)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
