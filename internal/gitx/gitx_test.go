package gitx

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func newRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	runGit(t, root, "init")
	runGit(t, root, "config", "user.email", "test@example.com")
	runGit(t, root, "config", "user.name", "test")
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-m", "init")
	return root
}

func TestRunStringAndRunInput(t *testing.T) {
	root := newRepo(t)
	r, err := New(root)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	ctx := context.Background()

	out, err := r.RunString(ctx, "rev-parse", "--is-inside-work-tree")
	if err != nil {
		t.Fatal(err)
	}
	if out != "true" {
		t.Fatalf("rev-parse = %q", out)
	}

	// stdin must be wired through, not dropped.
	hash, err := r.RunInput(ctx, []byte("hello\n"), "hash-object", "--stdin")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "hash-object", "--stdin")
	cmd.Dir = root
	cmd.Stdin = strings.NewReader("hello\n")
	expected, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(hash)) != strings.TrimSpace(string(expected)) {
		t.Fatalf("RunInput hash = %q, want %q", hash, expected)
	}

	if r.Commands < 2 {
		t.Fatalf("command counter = %d", r.Commands)
	}
}

func TestRunReportsSanitizedError(t *testing.T) {
	root := newRepo(t)
	r, err := New(root)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	_, err = r.Run(context.Background(), "rev-parse", "--verify", "does-not-exist")
	var ge *Error
	if !errors.As(err, &ge) {
		t.Fatalf("expected *gitx.Error, got %T %v", err, err)
	}
	if ge.ExitCode == 0 || len(ge.Args) == 0 {
		t.Fatalf("unexpected error fields: %+v", ge)
	}
	if strings.Contains(ge.Stderr, "\x00") {
		t.Fatal("stderr not sanitized")
	}
}

func TestRunTimeout(t *testing.T) {
	root := newRepo(t)
	r, err := New(root)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	r.Timeout = time.Nanosecond
	_, err = r.Run(context.Background(), "log", "--all")
	var ge *Error
	if !errors.As(err, &ge) {
		t.Fatalf("expected *gitx.Error, got %T %v", err, err)
	}
	if ge.Stderr != "timed out" {
		t.Fatalf("stderr = %q, want timed out", ge.Stderr)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout must wrap DeadlineExceeded: %v", err)
	}
}

func TestStreamLog(t *testing.T) {
	root := newRepo(t)
	r, err := New(root)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	stream, err := r.Stream(context.Background(), "log", "--format=%H", "-n", "1")
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(stream.Stdout)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if err := stream.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	head := runGit(t, root, "rev-parse", "HEAD")
	if strings.TrimSpace(string(data)) != head {
		t.Fatalf("stream = %q, want %q", data, head)
	}
}

func TestDiscoverAndHooksDir(t *testing.T) {
	root := newRepo(t)
	r, err := New(root)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	repo, err := Discover(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if !sameDir(t, repo.Root, root) {
		t.Fatalf("root = %s, want %s", repo.Root, root)
	}
	if !filepath.IsAbs(repo.GitDir) || !filepath.IsAbs(repo.CommonDir) {
		t.Fatalf("git dirs must be absolute: %+v", repo)
	}
	if filepath.Clean(repo.GitDir) != filepath.Clean(repo.CommonDir) {
		t.Fatalf("main worktree gitdir and commondir should match: %+v", repo)
	}

	hooks, err := r.HooksDir(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !sameDir(t, hooks, filepath.Join(root, ".git", "hooks")) {
		t.Fatalf("hooks dir = %s", hooks)
	}

	custom := t.TempDir()
	runGit(t, root, "config", "core.hooksPath", custom)
	hooks, err = r.HooksDir(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !sameDir(t, hooks, custom) {
		t.Fatalf("core.hooksPath ignored: %s", hooks)
	}
}

// sameDir compares two paths by file identity. Git reports resolved paths, so a
// textual comparison fails wherever the temporary directory is reached through
// a symlink (macOS /var -> /private/var) or a Windows 8.3 short name.
func sameDir(t *testing.T, got, want string) bool {
	t.Helper()
	gi, err := os.Stat(got)
	if err != nil {
		t.Fatalf("stat %s: %v", got, err)
	}
	wi, err := os.Stat(want)
	if err != nil {
		t.Fatalf("stat %s: %v", want, err)
	}
	return os.SameFile(gi, wi)
}

func TestDiscoverLinkedWorktreeCommonDir(t *testing.T) {
	root := newRepo(t)
	linked := filepath.Join(filepath.Dir(root), filepath.Base(root)+"-wt")
	runGit(t, root, "worktree", "add", linked, "-b", "wt")
	r, err := New(linked)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	repo, err := Discover(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(repo.GitDir) == filepath.Clean(repo.CommonDir) {
		t.Fatalf("linked worktree gitdir should differ from commondir: %+v", repo)
	}
	if !strings.Contains(repo.GitDir, "worktrees") {
		t.Fatalf("unexpected linked gitdir: %s", repo.GitDir)
	}
}

func TestNotARepo(t *testing.T) {
	dir := t.TempDir()
	r, err := New(dir)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	_, err = r.Run(context.Background(), "rev-parse", "--show-toplevel")
	if err == nil || !IsNotARepo(err) {
		t.Fatalf("expected IsNotARepo, got %v", err)
	}
	if IsNotARepo(errors.New("other")) {
		t.Fatal("unrelated errors must not classify as not-a-repo")
	}
}

func TestHardenedEnvStripsDangerousVariables(t *testing.T) {
	t.Setenv("GIT_EXTERNAL_DIFF", "evil")
	t.Setenv("GIT_TRACE", "1")
	t.Setenv("GIT_TRACE_PACKET", "1")
	env := hardenedEnv()
	joined := strings.Join(env, "\n")
	for _, banned := range []string{"GIT_EXTERNAL_DIFF=evil", "GIT_TRACE=1", "GIT_TRACE_PACKET=1"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("%s leaked into the hardened environment", banned)
		}
	}
	for _, required := range []string{"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C"} {
		if !strings.Contains(joined, required) {
			t.Fatalf("missing %s", required)
		}
	}
}

func TestSanitizeStderrBoundsLength(t *testing.T) {
	long := strings.Repeat("x", 1000)
	got := sanitizeStderr("  " + long + "  ")
	if len(got) > 403 {
		t.Fatalf("sanitized stderr too long: %d", len(got))
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatal("truncation marker missing")
	}
}

func TestIsZeroOID(t *testing.T) {
	if !IsZeroOID(strings.Repeat("0", 40)) || !IsZeroOID(strings.Repeat("0", 64)) {
		t.Fatal("zero OIDs not recognized")
	}
	for _, bad := range []string{"", "0", strings.Repeat("0", 39) + "1", "abc"} {
		if IsZeroOID(bad) {
			t.Fatalf("%q classified as zero OID", bad)
		}
	}
}

func TestSplitNUL(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"a", 1},
		{"a\x00", 1},
		{"a\x00b\x00", 2},
	}
	for _, c := range cases {
		if got := SplitNUL([]byte(c.in)); len(got) != c.want {
			t.Fatalf("SplitNUL(%q) = %v", c.in, got)
		}
	}
}
