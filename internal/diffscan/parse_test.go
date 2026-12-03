package diffscan

import (
	"strings"
	"testing"
)

const sha = "5f2c1a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39"

func record(diff string) string {
	return "\x1e" + sha + "\x1f1700000000\n" + diff
}

func collect(src string, limits Limits) ([]Line, []CommitStat, Stats) {
	var lines []Line
	var commits []CommitStat
	p := NewParser(Callbacks{
		OnLine:   func(l Line) { lines = append(lines, l) },
		OnCommit: func(c CommitStat) { commits = append(commits, c) },
	})
	p.Limits = limits
	if err := p.Parse(strings.NewReader(src)); err != nil {
		panic(err)
	}
	return lines, commits, p.Stats()
}

func TestBasicAddedLines(t *testing.T) {
	patch := record("diff --git a/app.py b/app.py\n" +
		"index 111..222 100644\n" +
		"--- a/app.py\n" +
		"+++ b/app.py\n" +
		"@@ -0,0 +1,3 @@\n" +
		"+one\n" +
		"+two\n" +
		"+three\n")
	lines, commits, stats := collect(patch, DefaultLimits())
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3: %+v", len(lines), lines)
	}
	if lines[0].Line != 1 || lines[1].Line != 2 || lines[2].Line != 3 {
		t.Fatalf("line numbers wrong: %+v", lines)
	}
	if lines[2].Text != "three" || lines[2].File != "app.py" {
		t.Fatalf("unexpected line: %+v", lines[2])
	}
	if stats.AddedLinesInspected != 3 || stats.FilesInspected != 1 || stats.Commits != 1 {
		t.Fatalf("stats wrong: %+v", stats)
	}
	if len(commits) != 1 || commits[0].FilesChanged != 1 || commits[0].AddedLines != 3 {
		t.Fatalf("commit stats wrong: %+v", commits)
	}
}

func TestDeletedLinesIgnored(t *testing.T) {
	patch := record("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n" +
		"@@ -1,2 +1,1 @@\n-gone\n+kept\n")
	lines, _, _ := collect(patch, DefaultLimits())
	if len(lines) != 1 || lines[0].Text != "kept" {
		t.Fatalf("deleted lines must be ignored: %+v", lines)
	}
}

func TestLineNumberAtOneThousand(t *testing.T) {
	patch := record("diff --git a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n" +
		"@@ -999,0 +1000,1 @@\n+secret at line 1000\n")
	lines, _, _ := collect(patch, DefaultLimits())
	if len(lines) != 1 || lines[0].Line != 1000 {
		t.Fatalf("expected line 1000, got %+v", lines)
	}
}

func TestCRLFAndNoNewlineMarker(t *testing.T) {
	patch := record("diff --git a/w.txt b/w.txt\n--- a/w.txt\n+++ b/w.txt\n" +
		"@@ -0,0 +1,2 @@\n+first\r\n+second\n\\ No newline at end of file\n")
	lines, _, _ := collect(patch, DefaultLimits())
	if len(lines) != 2 {
		t.Fatalf("got %d lines", len(lines))
	}
	if lines[0].Text != "first" || lines[1].Text != "second" {
		t.Fatalf("CRLF not normalized: %q %q", lines[0].Text, lines[1].Text)
	}
}

func TestPlusPlusPlusInsideHunkIsContent(t *testing.T) {
	patch := record("diff --git a/x.md b/x.md\n--- a/x.md\n+++ b/x.md\n" +
		"@@ -0,0 +1,1 @@\n+++this is added content\n")
	lines, _, _ := collect(patch, DefaultLimits())
	if len(lines) != 1 || lines[0].Text != "++this is added content" {
		t.Fatalf("plus-prefixed content mishandled: %+v", lines)
	}
}

func TestBinarySkipped(t *testing.T) {
	patch := record("diff --git a/logo.png b/logo.png\nnew file mode 100644\n" +
		"Binary files /dev/null and b/logo.png differ\n")
	lines, _, stats := collect(patch, DefaultLimits())
	if len(lines) != 0 {
		t.Fatalf("binary content must not be decoded: %+v", lines)
	}
	if len(stats.Warnings) == 0 || stats.Warnings[0].Code != "binary-skipped" {
		t.Fatalf("expected a binary warning: %+v", stats.Warnings)
	}
}

func TestBinaryCredentialContainerIsUnscanned(t *testing.T) {
	for _, name := range []string{"certs/bundle.p12", "keys/store.jks", "vault.kdbx", "key.pfx"} {
		patch := record("diff --git a/" + name + " b/" + name + "\nnew file mode 100644\n" +
			"Binary files /dev/null and b/" + name + " differ\n")
		_, _, stats := collect(patch, DefaultLimits())
		if !stats.Unscanned {
			t.Fatalf("%s: a binary credential container must be marked unscanned", name)
		}
		found := false
		for _, w := range stats.Warnings {
			if w.Code == "binary-credential-container" && w.File == name {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: expected a binary-credential-container warning, got %+v", name, stats.Warnings)
		}
	}
}

func TestPlainBinaryStaysNonBlocking(t *testing.T) {
	patch := record("diff --git a/assets/logo.png b/assets/logo.png\nnew file mode 100644\n" +
		"Binary files /dev/null and b/assets/logo.png differ\n")
	_, _, stats := collect(patch, DefaultLimits())
	if stats.Unscanned {
		t.Fatal("an ordinary image must not be treated as unscanned content")
	}
}

func TestRenameOnlyYieldsNothing(t *testing.T) {
	patch := record("diff --git a/old.txt b/new.txt\nsimilarity index 100%\nrename from old.txt\nrename to new.txt\n")
	lines, commits, _ := collect(patch, DefaultLimits())
	if len(lines) != 0 {
		t.Fatalf("rename-only commit produced added lines: %+v", lines)
	}
	if len(commits) != 1 {
		t.Fatal("commit record missing")
	}
}

func TestQuotedAndUnicodePaths(t *testing.T) {
	patch := record("diff --git \"a/caf\\303\\251.txt\" \"b/caf\\303\\251.txt\"\n" +
		"--- \"a/caf\\303\\251.txt\"\n+++ \"b/caf\\303\\251.txt\"\n" +
		"@@ -0,0 +1,1 @@\n+x\n")
	lines, _, _ := collect(patch, DefaultLimits())
	if len(lines) != 1 || lines[0].File != "café.txt" {
		t.Fatalf("quoted path not decoded: %+v", lines)
	}
}

func TestPathWithSpaces(t *testing.T) {
	patch := record("diff --git a/my dir/a file.txt b/my dir/a file.txt\n" +
		"--- a/my dir/a file.txt\n+++ b/my dir/a file.txt\n" +
		"@@ -0,0 +1,1 @@\n+x\n")
	lines, _, _ := collect(patch, DefaultLimits())
	if len(lines) != 1 || lines[0].File != "my dir/a file.txt" {
		t.Fatalf("spaces mishandled: %+v", lines)
	}
}

func TestPathTraversalRejected(t *testing.T) {
	cases := []string{
		"+++ b/../../etc/passwd",
		"+++ /etc/passwd",
		"+++ b/C:/Windows/system.ini",
		"+++ b/a\\b",
		"+++ b/a\x00b",
	}
	for _, c := range cases {
		patch := record("diff --git a/x b/x\n--- a/x\n" + c + "\n@@ -0,0 +1,1 @@\n+x\n")
		lines, _, stats := collect(patch, DefaultLimits())
		if len(lines) != 0 {
			t.Errorf("unsafe path %q produced lines: %+v", c, lines)
		}
		found := false
		for _, w := range stats.Warnings {
			if w.Code == "invalid-path" {
				found = true
			}
		}
		if !found {
			t.Errorf("unsafe path %q produced no warning", c)
		}
	}
}

func TestLineLengthLimit(t *testing.T) {
	long := strings.Repeat("A", 200)
	patch := record("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,1 @@\n+" + long + "\n")
	limits := DefaultLimits()
	limits.MaxLineBytes = 50
	lines, _, stats := collect(patch, limits)
	if len(lines) != 1 {
		t.Fatalf("expected one truncated line, got %d", len(lines))
	}
	if len(lines[0].Text) > 50 {
		t.Fatalf("line not truncated: %d bytes", len(lines[0].Text))
	}
	if !stats.Truncated || !stats.Unscanned || stats.Incomplete {
		t.Fatalf("line truncation should set truncated and unscanned: %+v", stats)
	}
	if len(stats.Warnings) == 0 || stats.Warnings[0].Code != "line-too-long" {
		t.Fatalf("missing line-too-long warning: %+v", stats.Warnings)
	}
}

func TestFileSizeLimit(t *testing.T) {
	body := strings.Repeat("+0123456789\n", 50)
	patch := record("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,50 @@\n" + body)
	limits := DefaultLimits()
	limits.MaxFileBytes = 50
	lines, _, stats := collect(patch, limits)
	if len(lines) >= 50 {
		t.Fatalf("file limit not enforced: %d lines", len(lines))
	}
	if !stats.Truncated {
		t.Fatal("file truncation should set truncated")
	}
	if !stats.Unscanned {
		t.Fatal("file truncation must be reported as unscanned content")
	}
	found := false
	for _, w := range stats.Warnings {
		if w.Code == "file-too-large" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing file-too-large warning: %+v", stats.Warnings)
	}
}

// A secret placed after the per-file byte limit is never emitted to the
// scanner, so the parse must be marked as unscanned rather than clean.
func TestSecretBeyondFileLimitIsUnscanned(t *testing.T) {
	var body strings.Builder
	for i := 0; i < 40; i++ {
		body.WriteString("+ordinary line of configuration text\n")
	}
	body.WriteString("+token = \"ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n")
	patch := record("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,41 @@\n" + body.String())
	limits := DefaultLimits()
	limits.MaxFileBytes = 200
	lines, _, stats := collect(patch, limits)
	for _, l := range lines {
		if strings.Contains(l.Text, "ghp_") {
			t.Fatal("test premise broken: secret line was emitted")
		}
	}
	if !stats.Unscanned || !stats.Truncated {
		t.Fatalf("skipped file content must be reported as unscanned: %+v", stats)
	}
}

func TestCommitLimit(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 5; i++ {
		b.WriteString(record("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,1 @@\n+x\n"))
	}
	limits := DefaultLimits()
	limits.MaxCommits = 2
	_, _, stats := collect(b.String(), limits)
	if !stats.Incomplete || !stats.Truncated {
		t.Fatalf("commit limit must mark the scan incomplete: %+v", stats)
	}
}

func TestPatchSizeLimit(t *testing.T) {
	patch := record("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,50 @@\n" +
		strings.Repeat("+0123456789012345678901234567890123456789\n", 50))
	limits := DefaultLimits()
	limits.MaxPatchBytes = 500
	_, _, stats := collect(patch, limits)
	if !stats.Incomplete {
		t.Fatalf("patch limit must mark the scan incomplete: %+v", stats)
	}
}

func TestMultiLineBlock(t *testing.T) {
	patch := record("diff --git a/key.pem b/key.pem\n--- a/key.pem\n+++ b/key.pem\n" +
		"@@ -0,0 +1,3 @@\n+-----BEGIN RSA PRIVATE KEY-----\n+MIIEowIBAAKCAQEA\n+-----END RSA PRIVATE KEY-----\n")
	var blocks [][]Line
	p := NewParser(Callbacks{OnBlock: func(l []Line) { blocks = append(blocks, l) }})
	p.Limits = DefaultLimits()
	if err := p.Parse(strings.NewReader(patch)); err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || len(blocks[0]) != 3 {
		t.Fatalf("expected one 3-line block, got %+v", blocks)
	}
}

func TestBlockWindowBounded(t *testing.T) {
	var diff strings.Builder
	diff.WriteString("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,100 @@\n")
	for i := 0; i < 100; i++ {
		diff.WriteString("+0123456789012345678901234567890123456789\n")
	}
	var maxSeen int
	p := NewParser(Callbacks{OnBlock: func(l []Line) {
		if len(l) > maxSeen {
			maxSeen = len(l)
		}
	}})
	p.Limits = DefaultLimits()
	p.WindowLines = 10
	if err := p.Parse(strings.NewReader(record(diff.String()))); err != nil {
		t.Fatal(err)
	}
	if maxSeen > 10 {
		t.Fatalf("window exceeded its bound: %d", maxSeen)
	}
}

func TestMultipleCommits(t *testing.T) {
	src := record("diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -0,0 +1,1 @@\n+one\n") +
		"\x1e1111111111111111111111111111111111111111\x1f1700000100\n" +
		"diff --git a/b b/b\n--- a/b\n+++ b/b\n@@ -0,0 +1,1 @@\n+two\n"
	lines, commits, stats := collect(src, DefaultLimits())
	if len(lines) != 2 || len(commits) != 2 || stats.Commits != 2 {
		t.Fatalf("multi-commit parse wrong: %d lines %d commits %+v", len(lines), len(commits), stats)
	}
	if lines[1].Commit != "1111111111111111111111111111111111111111" {
		t.Fatalf("commit attribution wrong: %+v", lines[1])
	}
}

func TestValidatePath(t *testing.T) {
	ok := []string{"a.txt", "dir/sub/file.go", "café.txt", "with space.txt"}
	for _, p := range ok {
		if _, valid := ValidatePath(p); !valid {
			t.Errorf("expected %q to be valid", p)
		}
	}
	bad := []string{"", "/abs", "../up", "a/../../b", "a\\b", "C:/x", "a\x00b", "./x/../"}
	for _, p := range bad {
		if _, valid := ValidatePath(p); valid {
			t.Errorf("expected %q to be rejected", p)
		}
	}
}
