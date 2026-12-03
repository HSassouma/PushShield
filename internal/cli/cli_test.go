package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pushshield/pushshield/internal/logging"
	"github.com/pushshield/pushshield/internal/report"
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

func newTestRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	runGit(t, root, "init")
	runGit(t, root, "config", "user.email", "test@example.com")
	runGit(t, root, "config", "user.name", "test")
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-m", "init")
	return root
}

func newApp(t *testing.T, dir string) (*App, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := &App{
		Stdin:   strings.NewReader(""),
		Stdout:  &stdout,
		Stderr:  &stderr,
		WorkDir: dir,
		Log:     logging.New(&stderr, logging.LevelError),
	}
	return app, &stdout, &stderr
}

func decodeOne(t *testing.T, out string) report.Envelope {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(out))
	var env report.Envelope
	if err := dec.Decode(&env); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", err, out)
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		t.Fatalf("stdout contains more than one JSON document:\n%s", out)
	}
	return env
}

func TestVersionRejectsArguments(t *testing.T) {
	root := newTestRepo(t)
	app, stdout, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{"--json", "version", "extra"})
	if code != ExitUsage {
		t.Fatalf("exit = %d, want %d", code, ExitUsage)
	}
	env := decodeOne(t, stdout.String())
	if env.Result != report.ResultError || env.Error == nil || env.Error.Code != "E_USAGE" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestShowScopeJSONIsOneDocument(t *testing.T) {
	root := newTestRepo(t)
	if err := os.WriteFile(filepath.Join(root, "b.txt"), []byte("b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-m", "second")

	app, stdout, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{"--json", "scan", "--show-scope", "--from", "HEAD~1", "--to", "HEAD"})
	if code != ExitAllowed {
		t.Fatalf("exit = %d, want 0; stdout=%s", code, stdout)
	}
	env := decodeOne(t, stdout.String())
	if env.Result != report.ResultAllowed || env.Scan == nil {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if env.Scan.CommitsScanned != 0 {
		t.Fatalf("show-scope must not claim a scan: %+v", env.Scan)
	}
	if len(env.Scan.Commits) != 1 || env.Scan.Commits[0].SHA == "" {
		t.Fatalf("scope commits missing: %+v", env.Scan.Commits)
	}
	if env.Summary == nil || env.Summary.Total != 0 || env.Policy == nil || env.Policy.Blocked {
		t.Fatalf("preview must be allowed and empty: %+v", env)
	}
}

func TestShowScopeDoesNotOverwriteLastReport(t *testing.T) {
	root := newTestRepo(t)
	reportDir := filepath.Join(root, ".git", "pushshield")
	if err := os.MkdirAll(reportDir, 0o700); err != nil {
		t.Fatal(err)
	}
	last := filepath.Join(reportDir, "last-report.json")
	sentinel := []byte(`{"sentinel":true}`)
	if err := os.WriteFile(last, sentinel, 0o600); err != nil {
		t.Fatal(err)
	}
	app, _, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{"--json", "scan", "--show-scope", "--from", "HEAD~0", "--to", "HEAD"})
	if code != ExitAllowed {
		t.Fatalf("exit = %d", code)
	}
	got, err := os.ReadFile(last)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Fatalf("show-scope overwrote last-report.json: %s", got)
	}
}

func TestScanBlocksSecretAndWritesReportFile(t *testing.T) {
	root := newTestRepo(t)
	secret := "AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n"
	if err := os.WriteFile(filepath.Join(root, "leak.env"), []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-m", "leak")

	reportPath := filepath.Join(root, ".git", "pushshield", "explicit.json")
	app, stdout, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{
		"--json", "scan", "--from", "HEAD~1", "--to", "HEAD", "--report-file", reportPath,
	})
	if code != ExitBlocked {
		t.Fatalf("exit = %d, want %d; stdout=%s", code, ExitBlocked, stdout)
	}
	env := decodeOne(t, stdout.String())
	if env.Result != report.ResultBlocked || len(env.Findings) == 0 {
		t.Fatalf("expected blocked findings: %+v", env)
	}
	if env.Summary == nil || env.Summary.Blocking == 0 {
		t.Fatalf("expected blocking summary: %+v", env.Summary)
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("report file not written: %v", err)
	}
	if strings.TrimSpace(string(data)) != strings.TrimSpace(stdout.String()) {
		t.Fatalf("report file differs from stdout")
	}
	// The secret must never appear in any output.
	if strings.Contains(stdout.String(), "AKIAQ7Z2M4X9B6N8V3KL") {
		t.Fatal("raw secret leaked to stdout")
	}
	if strings.Contains(string(data), "AKIAQ7Z2M4X9B6N8V3KL") {
		t.Fatal("raw secret leaked to report file")
	}
}

func TestScanWritesImplicitLastReport(t *testing.T) {
	root := newTestRepo(t)
	app, _, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{"--json", "scan", "--from", "HEAD~0", "--to", "HEAD"})
	if code != ExitAllowed {
		t.Fatalf("exit = %d", code)
	}
	if _, err := os.Stat(filepath.Join(root, ".git", "pushshield", "last-report.json")); err != nil {
		t.Fatalf("implicit last report missing: %v", err)
	}
}

// The report file must be accepted when the same directory is reached through a
// symlink or a Windows short name, and rejected when it genuinely escapes.
func TestWithinDirComparesFileIdentity(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git", "pushshield"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !withinDir(filepath.Join(dir, ".git"), filepath.Join(dir, ".git", "pushshield", "r.json")) {
		t.Fatal("a path inside the directory must be accepted")
	}
	if withinDir(filepath.Join(dir, ".git"), filepath.Join(dir, "elsewhere", "r.json")) {
		t.Fatal("a path outside the directory must be rejected")
	}
	if withinDir(filepath.Join(dir, ".git"), filepath.Join(dir, ".git", "..", "escape.json")) {
		t.Fatal("a path escaping the directory must be rejected")
	}
	if withinDir(filepath.Join(dir, ".git"), filepath.Join(dir, ".gitcoin", "r.json")) {
		t.Fatal("a sibling with a shared name prefix must be rejected")
	}

	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(dir, ".git"), link); err != nil {
		t.Skipf("symlinks are not permitted here: %v", err)
	}
	if !withinDir(filepath.Join(dir, ".git"), filepath.Join(link, "pushshield", "r.json")) {
		t.Fatal("the same directory reached through a symlink must be accepted")
	}
}

func TestExplicitReportFileFailureIsAnError(t *testing.T) {
	root := newTestRepo(t)
	// A directory is not a valid report file path; the write must fail loudly.
	dirPath := filepath.Join(root, ".git", "pushshield")
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	app, stdout, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{
		"--json", "scan", "--from", "HEAD~0", "--to", "HEAD", "--report-file", dirPath,
	})
	if code != ExitInternal {
		t.Fatalf("exit = %d, want %d; stdout=%s", code, ExitInternal, stdout)
	}
	env := decodeOne(t, stdout.String())
	if env.Result != report.ResultError || env.Error == nil || env.Error.Code != "E_INTERNAL" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestHookDeletionIsAllowed(t *testing.T) {
	root := newTestRepo(t)
	head := runGit(t, root, "rev-parse", "HEAD")
	zero := strings.Repeat("0", 40)
	input := filepath.Join(root, "hook-input.txt")
	line := "(delete) " + zero + " refs/heads/gone " + head + "\n"
	if err := os.WriteFile(input, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	app, stdout, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{"--json", "scan", "--hook", "--stdin-file", input})
	if code != ExitAllowed {
		t.Fatalf("deletion scan exit = %d; stdout=%s", code, stdout)
	}
	env := decodeOne(t, stdout.String())
	if env.Result != report.ResultAllowed || env.Scan == nil || len(env.Scan.Refs) != 1 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if env.Scan.Refs[0].Type != "delete" || env.Scan.Refs[0].LocalOID != zero {
		t.Fatalf("unexpected ref: %+v", env.Scan.Refs[0])
	}
}

func TestHookMalformedInputIsUsageError(t *testing.T) {
	root := newTestRepo(t)
	input := filepath.Join(root, "hook-input.txt")
	if err := os.WriteFile(input, []byte("not a hook line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app, stdout, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{"--json", "scan", "--hook", "--stdin-file", input})
	if code != ExitUsage {
		t.Fatalf("exit = %d, want %d", code, ExitUsage)
	}
	env := decodeOne(t, stdout.String())
	if env.Error == nil || env.Error.Code != "E_USAGE" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestHookEmptyInputAllows(t *testing.T) {
	root := newTestRepo(t)
	input := filepath.Join(root, "hook-input.txt")
	if err := os.WriteFile(input, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	app, stdout, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{"--json", "scan", "--hook", "--stdin-file", input})
	if code != ExitAllowed {
		t.Fatalf("exit = %d", code)
	}
	env := decodeOne(t, stdout.String())
	if env.Scan == nil || env.Scan.CommitsScanned != 0 || len(env.Findings) != 0 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestScanRejectsReportFileOutsideGitDir(t *testing.T) {
	root := newTestRepo(t)
	outside := filepath.Join(t.TempDir(), "report.json")
	app, stdout, _ := newApp(t, root)
	code := app.Run(t.Context(), []string{
		"--json", "scan", "--from", "HEAD~0", "--to", "HEAD", "--report-file", outside,
	})
	if code != ExitUsage {
		t.Fatalf("exit = %d, want %d; stdout=%s", code, ExitUsage, stdout)
	}
	env := decodeOne(t, stdout.String())
	if env.Error == nil || env.Error.Code != "E_USAGE" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}
