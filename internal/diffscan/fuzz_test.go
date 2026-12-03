package diffscan

import (
	"bytes"
	"strings"
	"testing"
)

// FuzzParser checks that arbitrary diff-stream bytes are handled without a
// panic and that telemetry stays internally consistent.
func FuzzParser(f *testing.F) {
	seeds := []string{
		"",
		record("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,1 @@\n+x\n"),
		record("diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,1 @@\n+" + strings.Repeat("A", 70000) + "\n"),
		record("diff --git \"a/q\\303\\251.txt\" \"b/q\\303\\251.txt\"\n--- a/x\n+++ \"b/q\\303\\251.txt\"\n@@ -0,0 +1,1 @@\n+x\n"),
		"\x1eabc\x1f1700000000\ndiff --git a/a b/a\n+++ b/../../etc/passwd\n@@ -0,0 +1,1 @@\n+x\n",
		"\x1eabc\x1fnot-a-number\r\ndiff --git a/a b/a\r\n+++ b/a\r\n@@ -1,2 +1,2 @@\r\n-old\r\n+new\r\n",
		"\x1e\x1f\n@@ -1,1 +1,1 @@\n+orphan\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var lines int
		p := NewParser(Callbacks{
			OnLine:  func(Line) { lines++ },
			OnBlock: func([]Line) {},
		})
		p.Limits = DefaultLimits()
		// Bound the fuzzer's own work: the parser must stop at the patch cap.
		p.Limits.MaxPatchBytes = 1 << 20
		if err := p.Parse(bytes.NewReader(data)); err != nil {
			t.Fatalf("Parse returned an error for in-memory input: %v", err)
		}
		st := p.Stats()
		if lines > st.AddedLinesInspected {
			t.Fatalf("reported %d lines but counted %d inspected", lines, st.AddedLinesInspected)
		}
		if st.PatchBytes < 0 || st.AddedLinesInspected < 0 || st.Commits < 0 {
			t.Fatalf("negative telemetry: %+v", st)
		}
	})
}
