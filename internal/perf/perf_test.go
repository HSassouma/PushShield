// Package perf measures the engine against reproducible workloads. It is
// gated behind PUSHSHIELD_PERF=1 because generating a 50 MB / 500-commit
// repository is expensive; the CI default suite stays fast.
package perf

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pushshield/pushshield/internal/allowlist"
	"github.com/pushshield/pushshield/internal/config"
	"github.com/pushshield/pushshield/internal/gitx"
	"github.com/pushshield/pushshield/internal/logging"
	"github.com/pushshield/pushshield/internal/pushscope"
	"github.com/pushshield/pushshield/internal/rules"
	"github.com/pushshield/pushshield/internal/scanner"
)

var enginePath string

func TestMain(m *testing.M) {
	if _, err := exec.LookPath("git"); err != nil {
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "pushshield-perf-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer os.RemoveAll(dir)
	name := "pushshield"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	enginePath = filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", enginePath, "./cmd/pushshield")
	cmd.Dir = moduleRoot()
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building engine: %v\n%s", err, out)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func moduleRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// workloadRepo builds a repository with the requested shape and returns the
// head commit plus the number of added content bytes.
func workloadRepo(t *testing.T, commits, filesPerCommit, linesPerFile, secretEvery int) (string, string, int64) {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-b", "main")
	git(t, dir, "config", "user.email", "perf@example.com")
	git(t, dir, "config", "user.name", "perf")
	git(t, dir, "config", "commit.gpgsign", "false")

	var bytesWritten int64
	for c := 0; c < commits; c++ {
		for f := 0; f < filesPerCommit; f++ {
			name := filepath.Join(dir, fmt.Sprintf("pkg%d/file%d.txt", c%25, f))
			if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
				t.Fatal(err)
			}
			var b strings.Builder
			for l := 0; l < linesPerFile; l++ {
				if secretEvery > 0 && (c*filesPerCommit*linesPerFile+f*linesPerFile+l)%secretEvery == 0 {
					b.WriteString("AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n")
				} else {
					fmt.Fprintf(&b, "export VALUE_%d_%d=%d # ordinary generated configuration line\n", c, l, c*linesPerFile+l)
				}
			}
			if err := os.WriteFile(name, []byte(b.String()), 0o644); err != nil {
				t.Fatal(err)
			}
			bytesWritten += int64(b.Len())
		}
		git(t, dir, "add", "-A")
		git(t, dir, "commit", "-m", fmt.Sprintf("commit %d", c))
	}
	return dir, git(t, dir, "rev-parse", "HEAD"), bytesWritten
}

func diffArgs(commits []string) []string {
	args := []string{
		"-c", "core.quotepath=false",
		"log", "--no-walk", "--no-color", "--no-ext-diff", "--no-textconv",
		"-p", "--unified=0", "--diff-filter=ACMRT", "--find-renames",
		"--diff-merges=first-parent", "--no-abbrev",
		"--format=%x1e%H%x1f%ct",
	}
	return append(args, commits...)
}

type runStats struct {
	elapsed    time.Duration
	patchBytes int64
	allocBytes uint64
	allocs     uint64
	heapAlloc  uint64
	gitProcs   int
	commits    int
	findings   int
}

// runScan executes one full scan in-process and returns what it cost.
func runScan(t *testing.T, dir string, updates []pushscope.Update, maxCommits int64) runStats {
	t.Helper()
	runner, err := gitx.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.MaxCommits = maxCommits
	reg, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()

	scope, err := (&pushscope.Resolver{Runner: runner, Remote: "origin", MaxCommits: maxCommits}).Resolve(ctx, updates)
	if err != nil {
		t.Fatal(err)
	}
	var res *scanner.Result
	if len(scope.Commits) > 0 {
		stream, err := runner.Stream(ctx, diffArgs(scope.Commits)...)
		if err != nil {
			t.Fatal(err)
		}
		res, err = scanner.Run(stream.Stdout, scanner.Options{
			Cfg: &cfg, Registry: reg, Allow: allowlist.New(), Log: logging.Discard(),
		})
		waitErr := stream.Wait()
		stream.Close()
		if err != nil {
			t.Fatal(err)
		}
		if waitErr != nil {
			t.Fatal(waitErr)
		}
	} else {
		res = &scanner.Result{}
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)

	return runStats{
		elapsed:    elapsed,
		patchBytes: res.Stats.PatchBytes,
		allocBytes: after.TotalAlloc - before.TotalAlloc,
		allocs:     after.Mallocs - before.Mallocs,
		heapAlloc:  after.HeapAlloc,
		gitProcs:   runner.Commands,
		commits:    len(scope.Commits),
		findings:   len(res.Findings),
	}
}

func pctile(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	idx := int(float64(len(d)-1) * p)
	return d[idx]
}

func createUpdate(t *testing.T, dir, ref string) pushscope.Update {
	oid := git(t, dir, "rev-parse", ref)
	return pushscope.Update{
		LocalRef:  "refs/heads/" + strings.TrimPrefix(ref, "refs/heads/"),
		LocalOID:  oid,
		RemoteRef: "refs/heads/" + strings.TrimPrefix(ref, "refs/heads/"),
		RemoteOID: strings.Repeat("0", len(oid)),
		Type:      pushscope.TypeCreate,
	}
}

type workload struct {
	name       string
	dir        string
	updates    []pushscope.Update
	iterations int
	maxCommits int64
}

func TestPerformanceWorkloads(t *testing.T) {
	if os.Getenv("PUSHSHIELD_PERF") != "1" {
		t.Skip("set PUSHSHIELD_PERF=1 to generate workloads and measure performance")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}

	smallDir, _, _ := workloadRepo(t, 1, 4, 25, 0)
	mediumDir, _, _ := workloadRepo(t, 50, 4, 200, 200)
	largeDir, _, _ := workloadRepo(t, 500, 10, 100, 5000)

	cleanDir, _, _ := workloadRepo(t, 1, 400, 20, 0)
	secretsDir, _, _ := workloadRepo(t, 1, 400, 20, 3)
	bigDir := t.TempDir()
	git(t, bigDir, "init", "-b", "main")
	git(t, bigDir, "config", "user.email", "perf@example.com")
	git(t, bigDir, "config", "user.name", "perf")
	for i := 0; i < 3; i++ {
		var b strings.Builder
		for l := 0; l < 12000; l++ {
			b.WriteString("0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghij\n")
		}
		name := filepath.Join(bigDir, fmt.Sprintf("big%d.txt", i))
		if err := os.WriteFile(name, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git(t, bigDir, "add", "-A")
	git(t, bigDir, "commit", "-m", "large files")

	// Multi-ref: three branches over the medium history, resolved together.
	for i := 0; i < 3; i++ {
		git(t, mediumDir, "branch", fmt.Sprintf("feature-%d", i), fmt.Sprintf("HEAD~%d", i))
	}
	multiRef := []pushscope.Update{
		createUpdate(t, mediumDir, "feature-0"),
		createUpdate(t, mediumDir, "feature-1"),
		createUpdate(t, mediumDir, "feature-2"),
	}

	workloads := []workload{
		{name: "small-incremental", dir: smallDir, updates: []pushscope.Update{createUpdate(t, smallDir, "HEAD")}, iterations: 5, maxCommits: 500},
		{name: "medium-50-commits", dir: mediumDir, updates: []pushscope.Update{createUpdate(t, mediumDir, "HEAD")}, iterations: 5, maxCommits: 500},
		{name: "large-500-commits-50MB", dir: largeDir, updates: []pushscope.Update{createUpdate(t, largeDir, "HEAD")}, iterations: 5, maxCommits: 500},
		{name: "many-files-clean", dir: cleanDir, updates: []pushscope.Update{createUpdate(t, cleanDir, "HEAD")}, iterations: 5, maxCommits: 500},
		{name: "many-files-secrets", dir: secretsDir, updates: []pushscope.Update{createUpdate(t, secretsDir, "HEAD")}, iterations: 5, maxCommits: 500},
		{name: "large-files", dir: bigDir, updates: []pushscope.Update{createUpdate(t, bigDir, "HEAD")}, iterations: 5, maxCommits: 500},
		{name: "multiple-refs", dir: mediumDir, updates: multiRef, iterations: 5, maxCommits: 500},
	}

	t.Logf("%-26s %8s %8s %10s %10s %10s %12s %10s %8s %8s", "workload", "commits", "MB", "p50-ms", "p95-ms", "MB/s", "alloc-MB", "allocs", "git", "heap-MB")
	for _, w := range workloads {
		var durations []time.Duration
		var last runStats
		for i := 0; i < w.iterations; i++ {
			last = runScan(t, w.dir, w.updates, w.maxCommits)
			durations = append(durations, last.elapsed)
		}
		mb := float64(last.patchBytes) / (1024 * 1024)
		p50 := pctile(durations, 0.50)
		p95 := pctile(durations, 0.95)
		throughput := 0.0
		if p50 > 0 {
			throughput = mb / p50.Seconds()
		}
		t.Logf("%-26s %8d %8.1f %10.1f %10.1f %10.1f %12.1f %10d %8d %8.1f",
			w.name, last.commits, mb,
			float64(p50.Microseconds())/1000, float64(p95.Microseconds())/1000,
			throughput, float64(last.allocBytes)/(1024*1024), last.allocs, last.gitProcs,
			float64(last.heapAlloc)/(1024*1024))
		if w.name == "large-500-commits-50MB" && last.commits < 500 {
			t.Fatalf("large workload resolved only %d commits", last.commits)
		}
	}
}

// TestSmallIncrementalScanBudget verifies the 1.5 s median budget end to end,
// including process start-up, which the in-process numbers exclude.
func TestSmallIncrementalScanBudget(t *testing.T) {
	if os.Getenv("PUSHSHIELD_PERF") != "1" {
		t.Skip("set PUSHSHIELD_PERF=1 to measure the end-to-end budget")
	}
	dir, _, _ := workloadRepo(t, 2, 3, 30, 0)
	// Add one more commit so HEAD~1..HEAD is the incremental push.
	if err := os.WriteFile(filepath.Join(dir, "incremental.txt"), []byte("AWS_ACCESS_KEY_ID=AKIAQ7Z2M4X9B6N8V3KL\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-m", "incremental")

	var durations []time.Duration
	for i := 0; i < 15; i++ {
		start := time.Now()
		cmd := exec.Command(enginePath, "--json", "scan", "--from=HEAD~1", "--to=HEAD")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
		// The incremental commit intentionally contains a secret, so a blocked
		// scan (exit 1) is the expected, successful result.
		if out, err := cmd.CombinedOutput(); err != nil {
			if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
				t.Fatalf("scan failed: %v\n%s", err, out)
			}
		}
		durations = append(durations, time.Since(start))
	}
	median := pctile(durations, 0.5)
	p95 := pctile(durations, 0.95)
	t.Logf("small incremental CLI scan: median=%dms p95=%dms (budget 1500ms)",
		median.Milliseconds(), p95.Milliseconds())
	if median > 1500*time.Millisecond {
		t.Fatalf("median %s exceeds the 1.5s small-incremental budget", median)
	}

	// One sampled run for peak working set; the timing loop above stays
	// unperturbed by the sampler.
	var stdout, stderr strings.Builder
	rssCmd := exec.Command(enginePath, "--json", "scan", "--from=HEAD~1", "--to=HEAD")
	rssCmd.Dir = dir
	rssCmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	rssCmd.Stdout = &stdout
	rssCmd.Stderr = &stderr
	if err := rssCmd.Start(); err != nil {
		t.Fatalf("start scan for RSS sample: %v", err)
	}
	stop := startPeakSampler(rssCmd.Process)
	_ = rssCmd.Wait()
	if peak, ok := stop(); ok {
		t.Logf("small incremental CLI peak RSS: %.1f MB", float64(peak)/(1024*1024))
	}
}
