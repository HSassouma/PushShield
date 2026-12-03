// Package e2e drives real git pushes through the generated pre-push hook and
// the compiled engine. It is the only test that proves the full wiring:
// git -> shim -> engine -> policy -> exit code -> git.
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var enginePath string
var gitAvailable bool

func TestMain(m *testing.M) {
	if _, err := exec.LookPath("git"); err != nil {
		gitAvailable = false
		os.Exit(m.Run())
	}
	gitAvailable = true
	dir, err := os.MkdirTemp("", "pushshield-e2e-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	name := "pushshield"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	enginePath = filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", enginePath, "./cmd/pushshield")
	cmd.Dir = moduleRoot()
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building engine: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func moduleRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func run(t *testing.T, dir, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustRun(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	out, err := run(t, dir, name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(out)
}

type fixture struct {
	root string
	bare string
	work string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	bare := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	mustRun(t, root, "git", "init", "--bare", "-b", "main", bare)
	mustRun(t, root, "git", "clone", bare, work)
	mustRun(t, work, "git", "config", "user.email", "e2e@example.com")
	mustRun(t, work, "git", "config", "user.name", "e2e")
	write(t, work, "README.md", "clean\n")
	commit(t, work, "initial")
	install(t, work, enginePath)
	return &fixture{root: root, bare: bare, work: work}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func commit(t *testing.T, dir, message string) string {
	t.Helper()
	mustRun(t, dir, "git", "add", "-A")
	mustRun(t, dir, "git", "commit", "-m", message)
	return mustRun(t, dir, "git", "rev-parse", "HEAD")
}

func install(t *testing.T, work, engine string) {
	t.Helper()
	cmd := exec.Command(engine, "--json", "install-hook", "--engine", engine)
	cmd.Dir = work
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("install-hook: %v\n%s", err, out)
	}
}

func push(t *testing.T, work string, args ...string) (string, error) {
	t.Helper()
	return run(t, work, "git", append([]string{"push"}, args...)...)
}

type hookReport struct {
	Command string `json:"command"`
	Scan    *struct {
		Mode                string `json:"mode"`
		CommitsScanned      int    `json:"commitsScanned"`
		FilesInspected      int    `json:"filesInspected"`
		AddedLinesInspected int    `json:"addedLinesInspected"`
		Incomplete          bool   `json:"incomplete"`
		UnscannedContent    bool   `json:"unscannedContent"`
		Refs                []struct {
			LocalRef string `json:"localRef"`
			Type     string `json:"type"`
		} `json:"refs"`
	} `json:"scan"`
	Findings []struct {
		RuleID string `json:"ruleId"`
	} `json:"findings"`
	Warnings []struct {
		Code string `json:"code"`
	} `json:"warnings"`
}

func lastReport(t *testing.T, work string) hookReport {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(work, ".git", "pushshield", "last-report.json"))
	if err != nil {
		t.Fatalf("last report: %v", err)
	}
	var rep hookReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("last report JSON: %v", err)
	}
	return rep
}

func TestCleanPushAllowedAndReported(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	out, err := push(t, f.work, "-u", "origin", "main")
	if err != nil {
		t.Fatalf("clean push blocked: %v\n%s", err, out)
	}
	rep := lastReport(t, f.work)
	if rep.Command != "scan" || rep.Scan == nil || rep.Scan.Mode != "hook" {
		t.Fatalf("hook scan not recorded: %+v", rep)
	}
	if len(rep.Scan.Refs) != 1 || rep.Scan.Refs[0].Type != "create" {
		t.Fatalf("unexpected refs: %+v", rep.Scan.Refs)
	}
}

func TestSecretPushBlockedAndRemoteUnchanged(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	if out, err := push(t, f.work, "-u", "origin", "main"); err != nil {
		t.Fatalf("baseline push: %v\n%s", err, out)
	}
	before := mustRun(t, f.bare, "git", "rev-parse", "refs/heads/main")

	write(t, f.work, "leak.env", "AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n")
	commit(t, f.work, "leak")
	out, err := push(t, f.work, "origin", "main")
	if err == nil {
		t.Fatalf("secret push was not blocked:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "pushshield") {
		t.Fatalf("hook did not explain the block:\n%s", out)
	}
	after := mustRun(t, f.bare, "git", "rev-parse", "refs/heads/main")
	if before != after {
		t.Fatalf("remote moved despite a blocked push: %s -> %s", before, after)
	}
	rep := lastReport(t, f.work)
	if len(rep.Findings) == 0 || rep.Findings[0].RuleID != "aws-access-key-id" {
		t.Fatalf("blocking finding not recorded: %+v", rep)
	}
}

func TestAddThenDeleteSecretStillBlocked(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	if out, err := push(t, f.work, "-u", "origin", "main"); err != nil {
		t.Fatalf("baseline push: %v\n%s", err, out)
	}
	write(t, f.work, "leak.env", "AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n")
	commit(t, f.work, "add secret")
	if err := os.Remove(filepath.Join(f.work, "leak.env")); err != nil {
		t.Fatal(err)
	}
	commit(t, f.work, "remove secret")
	out, err := push(t, f.work, "origin", "main")
	if err == nil {
		t.Fatalf("history containing a secret was pushed:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "pushshield") {
		t.Fatalf("unexpected failure output:\n%s", out)
	}
}

func TestTagPushIsScanned(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	if out, err := push(t, f.work, "-u", "origin", "main"); err != nil {
		t.Fatalf("baseline push: %v\n%s", err, out)
	}
	mustRun(t, f.work, "git", "tag", "v1.0.0")
	if out, err := push(t, f.work, "origin", "refs/tags/v1.0.0"); err != nil {
		t.Fatalf("tag push blocked: %v\n%s", err, out)
	}
	rep := lastReport(t, f.work)
	if len(rep.Scan.Refs) != 1 || rep.Scan.Refs[0].LocalRef != "refs/tags/v1.0.0" || rep.Scan.Refs[0].Type != "create" {
		t.Fatalf("tag push was not scanned as a tag: %+v", rep.Scan.Refs)
	}
}

func TestTagWithSecretIsBlocked(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	if out, err := push(t, f.work, "-u", "origin", "main"); err != nil {
		t.Fatalf("baseline push: %v\n%s", err, out)
	}
	write(t, f.work, "leak.env", "AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n")
	commit(t, f.work, "leak")
	mustRun(t, f.work, "git", "tag", "v2.0.0")
	if out, err := push(t, f.work, "origin", "refs/tags/v2.0.0"); err == nil {
		t.Fatalf("tag containing a secret was pushed:\n%s", out)
	}
}

func TestBranchDeletionAllowed(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	if out, err := push(t, f.work, "-u", "origin", "main"); err != nil {
		t.Fatalf("baseline push: %v\n%s", err, out)
	}
	mustRun(t, f.work, "git", "checkout", "-b", "feature")
	write(t, f.work, "feature.txt", "feature\n")
	commit(t, f.work, "feature")
	if out, err := push(t, f.work, "origin", "feature"); err != nil {
		t.Fatalf("feature push: %v\n%s", err, out)
	}
	out, err := push(t, f.work, "origin", "--delete", "feature")
	if err != nil {
		t.Fatalf("branch deletion blocked: %v\n%s", err, out)
	}
	rep := lastReport(t, f.work)
	if len(rep.Scan.Refs) != 1 || rep.Scan.Refs[0].Type != "delete" {
		t.Fatalf("deletion not scanned as delete: %+v", rep.Scan.Refs)
	}
}

func TestForcePushAllowedForCleanHistory(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	if out, err := push(t, f.work, "-u", "origin", "main"); err != nil {
		t.Fatalf("baseline push: %v\n%s", err, out)
	}
	first := mustRun(t, f.work, "git", "rev-parse", "HEAD")
	write(t, f.work, "next.txt", "next\n")
	commit(t, f.work, "next")
	if out, err := push(t, f.work, "origin", "main"); err != nil {
		t.Fatalf("second push: %v\n%s", err, out)
	}
	mustRun(t, f.work, "git", "reset", "--hard", first)
	if out, err := push(t, f.work, "--force", "origin", "main"); err != nil {
		t.Fatalf("clean force push blocked: %v\n%s", err, out)
	}
}

func TestExistingHookRunsFirstAndIsRestored(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	root := t.TempDir()
	bare := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	mustRun(t, root, "git", "init", "--bare", "-b", "main", bare)
	mustRun(t, root, "git", "clone", bare, work)
	mustRun(t, work, "git", "config", "user.email", "e2e@example.com")
	mustRun(t, work, "git", "config", "user.name", "e2e")
	write(t, work, "README.md", "clean\n")
	commit(t, work, "initial")

	marker := filepath.Join(work, "user-hook-ran")
	hooks := filepath.Join(work, ".git", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	userHook := "#!/bin/sh\necho ran > '" + filepath.ToSlash(marker) + "'\nexit 0\n"
	if err := os.WriteFile(filepath.Join(hooks, "pre-push"), []byte(userHook), 0o755); err != nil {
		t.Fatal(err)
	}
	install(t, work, enginePath)
	if out, err := push(t, work, "-u", "origin", "main"); err != nil {
		t.Fatalf("push with chained hook: %v\n%s", err, out)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("user hook did not run: %v", err)
	}

	// A failing user hook must stop the push before the engine runs.
	chained := filepath.Join(hooks, "pre-push.pushshield-chained")
	if err := os.WriteFile(chained, []byte("#!/bin/sh\nexit 9\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, work, "next.txt", "next\n")
	commit(t, work, "next")
	if out, err := push(t, work, "origin", "main"); err == nil {
		t.Fatalf("failing user hook did not stop the push:\n%s", out)
	}
}

func TestLargePushIsScannedCompletely(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	for c := 0; c < 10; c++ {
		for file := 0; file < 30; file++ {
			name := filepath.Join("pkg", fmt.Sprintf("c%d", c), fmt.Sprintf("f%d.txt", file))
			if err := os.MkdirAll(filepath.Dir(filepath.Join(f.work, name)), 0o755); err != nil {
				t.Fatal(err)
			}
			var b strings.Builder
			for line := 0; line < 50; line++ {
				fmt.Fprintf(&b, "setting_%d_%d = \"ordinary configuration text\"\n", file, line)
			}
			write(t, f.work, name, b.String())
		}
		commit(t, f.work, fmt.Sprintf("batch %d", c))
	}
	started := time.Now()
	out, err := push(t, f.work, "-u", "origin", "main")
	if err != nil {
		t.Fatalf("large clean push blocked: %v\n%s", err, out)
	}
	elapsed := time.Since(started)
	rep := lastReport(t, f.work)
	if rep.Scan == nil || rep.Scan.CommitsScanned != 11 {
		t.Fatalf("large scan did not cover every commit: %+v", rep.Scan)
	}
	if rep.Scan.AddedLinesInspected < 15000 {
		t.Fatalf("large scan did not inspect every added line: %+v", rep.Scan)
	}
	if rep.Scan.Incomplete {
		t.Fatalf("clean large scan reported incomplete: %+v", rep.Scan)
	}
	t.Logf("scanned %d commits / %d lines in %s", rep.Scan.CommitsScanned, rep.Scan.AddedLinesInspected, elapsed)
	if elapsed > 30*time.Second {
		t.Fatalf("large push took %s, exceeding the engine timeout budget", elapsed)
	}
}

func TestCommitLimitFailsClosed(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	for c := 0; c < 8; c++ {
		write(t, f.work, fmt.Sprintf("file-%d.txt", c), "clean\n")
		commit(t, f.work, fmt.Sprintf("commit %d", c))
	}
	cfg := filepath.Join(f.root, "user-config.json")
	if err := os.WriteFile(cfg, []byte(`{"detection":{"maxCommits":5}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PUSHSHIELD_CONFIG", cfg)
	out, err := push(t, f.work, "-u", "origin", "main")
	if err == nil {
		t.Fatalf("truncated scan was allowed to push:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "incomplete") && !strings.Contains(strings.ToLower(out), "blocked") {
		t.Fatalf("truncation was not explained:\n%s", out)
	}
	rep := lastReport(t, f.work)
	if rep.Scan == nil || !rep.Scan.Incomplete {
		t.Fatalf("commit-limit truncation not reported: %+v", rep.Scan)
	}
}

// oversizedBundle writes a file larger than the default maxFileBytes and puts a
// credential after the boundary. The secret is therefore never examined; the
// only safe outcome is a blocked push that says content was skipped.
func oversizedBundle(t *testing.T, f *fixture) {
	t.Helper()
	var b strings.Builder
	for i := 0; i < 50000; i++ {
		fmt.Fprintf(&b, "setting_%05d = \"ordinary configuration text\"\n", i)
	}
	b.WriteString("token = \"ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n")
	if int64(b.Len()) <= 2097152 {
		t.Fatalf("fixture is not oversized: %d bytes", b.Len())
	}
	write(t, f.work, "bundle.txt", b.String())
	commit(t, f.work, "large bundle")
}

func TestOversizedFileFailsClosedByDefault(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	oversizedBundle(t, f)
	out, err := push(t, f.work, "-u", "origin", "main")
	if err == nil {
		t.Fatalf("push with unscanned oversized content was allowed:\n%s", out)
	}
	low := strings.ToLower(out)
	if !strings.Contains(low, "skipped") || !strings.Contains(low, "strictlargefiles") {
		t.Fatalf("block did not explain the skipped content:\n%s", out)
	}
	rep := lastReport(t, f.work)
	if rep.Scan == nil || !rep.Scan.UnscannedContent {
		t.Fatalf("unscanned content not recorded in the report: %+v", rep.Scan)
	}
	found := false
	for _, w := range rep.Warnings {
		if w.Code == "file-too-large" {
			found = true
		}
	}
	if !found {
		t.Fatalf("file-too-large warning missing: %+v", rep.Warnings)
	}
}

func TestOversizedFileUserOptOutAllowsPush(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	cfg := filepath.Join(f.root, "user-config.json")
	if err := os.WriteFile(cfg, []byte(`{"detection":{"strictLargeFiles":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PUSHSHIELD_CONFIG", cfg)
	oversizedBundle(t, f)
	out, err := push(t, f.work, "-u", "origin", "main")
	if err != nil {
		t.Fatalf("documented user opt-out did not allow the push: %v\n%s", err, out)
	}
	rep := lastReport(t, f.work)
	if rep.Scan == nil || !rep.Scan.UnscannedContent {
		t.Fatalf("opt-out must still record what was skipped: %+v", rep.Scan)
	}
}

func TestCorruptEngineFailsClosed(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	// Install with a private copy, then corrupt it after installation: this is
	// the real-world failure mode the shim must survive.
	private := filepath.Join(f.root, "private-engine")
	if runtime.GOOS == "windows" {
		private += ".exe"
	}
	data, err := os.ReadFile(enginePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(private, data, 0o755); err != nil {
		t.Fatal(err)
	}
	install(t, f.work, private)
	// Linux (notably under WSL) can briefly report ETXTBSY while the kernel
	// still holds the just-executed image. Retry the corruption write; the
	// product path under test is unaffected.
	var werr error
	for attempt := 0; attempt < 40; attempt++ {
		werr = os.WriteFile(private, []byte("not an executable"), 0o755)
		if werr == nil || !strings.Contains(werr.Error(), "text file busy") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if werr != nil {
		t.Fatal(werr)
	}
	out, err := push(t, f.work, "-u", "origin", "main")
	if err == nil {
		t.Fatalf("push succeeded with a corrupt engine:\n%s", out)
	}
	low := strings.ToLower(out)
	if !strings.Contains(low, "scanner failed") && !strings.Contains(low, "pushshield") {
		t.Fatalf("fail-closed message missing:\n%s", out)
	}
}

func TestMissingEngineFailsClosed(t *testing.T) {
	if !gitAvailable {
		t.Skip("git unavailable")
	}
	f := newFixture(t)
	private := filepath.Join(f.root, "private-engine")
	if runtime.GOOS == "windows" {
		private += ".exe"
	}
	data, err := os.ReadFile(enginePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(private, data, 0o755); err != nil {
		t.Fatal(err)
	}
	install(t, f.work, private)
	if err := os.Remove(private); err != nil {
		t.Fatal(err)
	}
	out, err := push(t, f.work, "-u", "origin", "main")
	if err == nil {
		t.Fatalf("push succeeded without an engine:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "scanner not found") {
		t.Fatalf("missing-engine message absent:\n%s", out)
	}
}
