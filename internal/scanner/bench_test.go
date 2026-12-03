package scanner

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/pushshield/pushshield/internal/allowlist"
	"github.com/pushshield/pushshield/internal/config"
	"github.com/pushshield/pushshield/internal/logging"
	"github.com/pushshield/pushshield/internal/rules"
)

// buildStream returns a synthetic `git log -p` stream with commits* files*
// lines added lines. One in every 500 lines contains a realistic AWS key so
// detection work is included, not just parsing.
func buildStream(commits, files, lines int) []byte {
	var b bytes.Buffer
	sha := strings.Repeat("a", 40)
	for c := 0; c < commits; c++ {
		fmt.Fprintf(&b, "\x1e%s\x1f%d\n", sha, 1700000000+c)
		for f := 0; f < files; f++ {
			name := fmt.Sprintf("pkg/file-%d-%d.txt", c, f)
			fmt.Fprintf(&b, "diff --git a/%s b/%s\nindex 111..222 100644\n--- a/%s\n+++ b/%s\n@@ -0,0 +1,%d @@\n", name, name, name, name, lines)
			for l := 0; l < lines; l++ {
				if (c*files*lines+f*lines+l)%500 == 0 {
					fmt.Fprintf(&b, "+AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n")
				} else {
					fmt.Fprintf(&b, "+value_%d_%d_%d = \"ordinary configuration text\"\n", c, f, l)
				}
			}
		}
	}
	return b.Bytes()
}

func BenchmarkScan(b *testing.B) {
	stream := buildStream(100, 5, 40) // 20k added lines
	reg, err := rules.Default()
	if err != nil {
		b.Fatal(err)
	}
	cfg := config.Defaults()
	allow := allowlist.New()
	b.SetBytes(int64(len(stream)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := Run(bytes.NewReader(stream), Options{
			Cfg: &cfg, Registry: reg, Allow: allow, Log: logging.Discard(),
		})
		if err != nil {
			b.Fatal(err)
		}
		if len(res.Findings) == 0 {
			b.Fatal("benchmark stream lost its planted finding")
		}
	}
}

func BenchmarkScanNoFindings(b *testing.B) {
	stream := buildStream(100, 5, 40)
	// Remove the planted keys to measure the common clean-path cost.
	stream = bytes.ReplaceAll(stream, []byte("AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL"), []byte("plain = \"ordinary configuration text\""))
	reg, _ := rules.Default()
	cfg := config.Defaults()
	allow := allowlist.New()
	b.SetBytes(int64(len(stream)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Run(bytes.NewReader(stream), Options{
			Cfg: &cfg, Registry: reg, Allow: allow, Log: logging.Discard(),
		}); err != nil {
			b.Fatal(err)
		}
	}
}
