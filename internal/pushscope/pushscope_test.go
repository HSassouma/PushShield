package pushscope

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pushshield/pushshield/internal/gitx"
)

func TestParseStdinCreateUpdateDelete(t *testing.T) {
	zero := strings.Repeat("0", 40)
	one := strings.Repeat("1", 40)
	two := strings.Repeat("2", 40)
	input := strings.Join([]string{
		"refs/heads/feature " + one + " refs/heads/feature " + zero,
		"refs/heads/main " + two + " refs/heads/main " + one,
		"(delete) " + zero + " refs/heads/gone " + one,
		"(delete) " + zero + " refs/tags/v1 " + two,
	}, "\n") + "\n"

	updates, err := ParseStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseStdin: %v", err)
	}
	if len(updates) != 4 {
		t.Fatalf("expected 4 updates, got %d", len(updates))
	}
	if updates[0].Type != TypeCreate || updates[0].LocalRef != "refs/heads/feature" {
		t.Fatalf("unexpected create: %+v", updates[0])
	}
	if updates[1].Type != TypeUpdate {
		t.Fatalf("unexpected update: %+v", updates[1])
	}
	if updates[2].Type != TypeDelete || updates[2].LocalRef != "refs/heads/gone" {
		t.Fatalf("deletion must normalize localRef to the remote ref: %+v", updates[2])
	}
	if updates[3].Type != TypeDelete || updates[3].LocalRef != "refs/tags/v1" {
		t.Fatalf("tag deletion not parsed: %+v", updates[3])
	}
}

func TestParseStdinAcceptsCRLFAndBlankLines(t *testing.T) {
	zero := strings.Repeat("0", 40)
	one := strings.Repeat("1", 40)
	input := "\r\nrefs/heads/a " + one + " refs/heads/a " + zero + "\r\n\r\n"
	updates, err := ParseStdin(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseStdin: %v", err)
	}
	if len(updates) != 1 || updates[0].Type != TypeCreate {
		t.Fatalf("unexpected updates: %+v", updates)
	}
}

func TestParseStdinEmpty(t *testing.T) {
	updates, err := ParseStdin(strings.NewReader(""))
	if err != nil || len(updates) != 0 {
		t.Fatalf("empty input: updates=%v err=%v", updates, err)
	}
}

func TestParseStdinRejectsMalformed(t *testing.T) {
	zero := strings.Repeat("0", 40)
	one := strings.Repeat("1", 40)
	cases := []string{
		"only three fields " + one,
		"too many fields " + one + " refs/heads/x " + zero,
		"refs/heads/a " + one + " refs/heads/a " + zero + " extra",
		"not-a-ref " + one + " refs/heads/a " + zero,
		"refs/heads/a short refs/heads/a " + zero,
		"refs/heads/a " + one + " refs/heads/a " + zero[:39],
		"(delete) " + one + " refs/heads/a " + zero,
		"refs/heads/a " + one + " refs/heads/a " + strings.Repeat("g", 40),
		"refs/heads/a " + one + " refs/heads/a " + zero + " \x00",
	}
	for _, input := range cases {
		if _, err := ParseStdin(strings.NewReader(input)); err == nil {
			t.Errorf("expected malformed error for %q", input)
		}
	}
}

func TestValidRemoteName(t *testing.T) {
	for _, ok := range []string{"origin", "upstream", "my-remote_1"} {
		if !ValidRemoteName(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a;b", "a|b", "a&b", "a$b", "a`b", "a\\b", "a'b", `a"b`, strings.Repeat("x", MaxRemoteNameLen+1)} {
		if ValidRemoteName(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

// --- repository-backed resolution tests ---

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

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newRepo(t *testing.T) (work string, oid1, oid2 string) {
	t.Helper()
	root := t.TempDir()
	bare := filepath.Join(root, "remote.git")
	work = filepath.Join(root, "work")
	runGit(t, root, "init", "--bare", bare)
	runGit(t, root, "clone", bare, work)
	runGit(t, work, "config", "user.email", "test@example.com")
	runGit(t, work, "config", "user.name", "test")
	writeFile(t, work, "a.txt", "a\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "first")
	runGit(t, work, "push", "-u", "origin", "HEAD:master")
	oid1 = runGit(t, work, "rev-parse", "HEAD")
	writeFile(t, work, "b.txt", "b\n")
	runGit(t, work, "add", ".")
	runGit(t, work, "commit", "-m", "second")
	oid2 = runGit(t, work, "rev-parse", "HEAD")
	return work, oid1, oid2
}

func TestResolveCreateUpdateForceAndTag(t *testing.T) {
	work, oid1, oid2 := newRepo(t)
	runner, err := gitx.New(work)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	ctx := context.Background()
	zero := strings.Repeat("0", 40)
	rs := &Resolver{Runner: runner, Remote: "origin"}

	create, err := rs.Resolve(ctx, []Update{{
		LocalRef: "refs/heads/feature", LocalOID: oid2,
		RemoteRef: "refs/heads/feature", RemoteOID: zero, Type: TypeCreate,
	}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(create.Commits) != 1 || create.Commits[0] != oid2 {
		t.Fatalf("create scope = %v, want [%s]", create.Commits, oid2)
	}
	if create.Strategy != StrategyUnreach {
		t.Fatalf("create strategy = %q", create.Strategy)
	}

	update, err := rs.Resolve(ctx, []Update{{
		LocalRef: "refs/heads/master", LocalOID: oid2,
		RemoteRef: "refs/heads/master", RemoteOID: oid1, Type: TypeUpdate,
	}})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if len(update.Commits) != 1 || update.Commits[0] != oid2 {
		t.Fatalf("update scope = %v, want [%s]", update.Commits, oid2)
	}

	// A force-push backwards discards remote commits; they are intentionally
	// not scanned.
	force, err := rs.Resolve(ctx, []Update{{
		LocalRef: "refs/heads/master", LocalOID: oid1,
		RemoteRef: "refs/heads/master", RemoteOID: oid2, Type: TypeUpdate,
	}})
	if err != nil {
		t.Fatalf("force: %v", err)
	}
	if len(force.Commits) != 0 {
		t.Fatalf("force-push scope = %v, want empty", force.Commits)
	}

	tag, err := rs.Resolve(ctx, []Update{{
		LocalRef: "refs/tags/v1", LocalOID: oid2,
		RemoteRef: "refs/tags/v1", RemoteOID: zero, Type: TypeCreate,
	}})
	if err != nil {
		t.Fatalf("tag: %v", err)
	}
	if len(tag.Commits) != 1 || tag.Commits[0] != oid2 {
		t.Fatalf("tag scope = %v, want [%s]", tag.Commits, oid2)
	}

	// A tag moved onto an already-pushed commit resolves zero commits.
	moved, err := rs.Resolve(ctx, []Update{{
		LocalRef: "refs/tags/v2", LocalOID: oid1,
		RemoteRef: "refs/tags/v2", RemoteOID: oid2, Type: TypeUpdate,
	}})
	if err != nil {
		t.Fatalf("tag move: %v", err)
	}
	if len(moved.Commits) != 0 {
		t.Fatalf("moved tag scope = %v, want empty", moved.Commits)
	}

	del, err := rs.Resolve(ctx, []Update{{
		LocalRef: "refs/heads/gone", LocalOID: zero,
		RemoteRef: "refs/heads/gone", RemoteOID: oid2, Type: TypeDelete,
	}})
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(del.Commits) != 0 || del.Updates[0].Type != TypeDelete {
		t.Fatalf("delete scope = %+v", del)
	}
}

func TestResolveDeduplicatesAcrossRefs(t *testing.T) {
	work, _, oid2 := newRepo(t)
	runner, err := gitx.New(work)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	zero := strings.Repeat("0", 40)
	rs := &Resolver{Runner: runner, Remote: "origin"}
	scope, err := rs.Resolve(context.Background(), []Update{
		{LocalRef: "refs/heads/a", LocalOID: oid2, RemoteRef: "refs/heads/a", RemoteOID: zero, Type: TypeCreate},
		{LocalRef: "refs/heads/b", LocalOID: oid2, RemoteRef: "refs/heads/b", RemoteOID: zero, Type: TypeCreate},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(scope.Commits) != 1 || scope.Commits[0] != oid2 {
		t.Fatalf("expected one deduplicated commit, got %v", scope.Commits)
	}
	if scope.Strategy != StrategyMixed && scope.Strategy != StrategyUnreach {
		t.Fatalf("unexpected strategy %q", scope.Strategy)
	}
}

func TestResolveBatchesObjectVerification(t *testing.T) {
	work, _, _ := newRepo(t)
	for i := 0; i < 6; i++ {
		writeFile(t, work, "f.txt", strings.Repeat("x", i+1)+"\n")
		runGit(t, work, "add", ".")
		runGit(t, work, "commit", "-m", "more")
	}
	runner, err := gitx.New(work)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	rs := &Resolver{Runner: runner, Remote: "origin"}
	zero := strings.Repeat("0", 40)
	head := runGit(t, work, "rev-parse", "HEAD")
	scope, err := rs.Resolve(context.Background(), []Update{{
		LocalRef: "refs/heads/big", LocalOID: head,
		RemoteRef: "refs/heads/big", RemoteOID: zero, Type: TypeCreate,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(scope.Commits) != 7 {
		t.Fatalf("expected 7 commits, got %d", len(scope.Commits))
	}
	// rev-list + one batched cat-file. A per-commit check would be >= 7.
	if runner.Commands > 4 {
		t.Fatalf("verification spawned %d git processes; expected batching", runner.Commands)
	}
}

func TestResolveMaxCommitsMarksIncomplete(t *testing.T) {
	work, _, _ := newRepo(t)
	for i := 0; i < 3; i++ {
		writeFile(t, work, "f.txt", strings.Repeat("y", i+1)+"\n")
		runGit(t, work, "add", ".")
		runGit(t, work, "commit", "-m", "more")
	}
	runner, err := gitx.New(work)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	rs := &Resolver{Runner: runner, Remote: "origin", MaxCommits: 1}
	zero := strings.Repeat("0", 40)
	head := runGit(t, work, "rev-parse", "HEAD")
	scope, err := rs.Resolve(context.Background(), []Update{{
		LocalRef: "refs/heads/big", LocalOID: head,
		RemoteRef: "refs/heads/big", RemoteOID: zero, Type: TypeCreate,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !scope.Truncated || !scope.Incomplete || len(scope.Commits) != 1 {
		t.Fatalf("truncation not enforced: %+v", scope)
	}
}

func TestResolveRejectsInjectedRemoteName(t *testing.T) {
	work, _, _ := newRepo(t)
	runner, err := gitx.New(work)
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	rs := &Resolver{Runner: runner, Remote: "origin;touch pwned"}
	if _, err := rs.Resolve(context.Background(), nil); err == nil {
		t.Fatal("injected remote name must be rejected")
	}
}
