// Package security is the adversarial suite: hostile hook input, engine
// failures, concurrency, resource limits, leak checks and configuration
// attacks. It drives the compiled engine and real Git, so every assertion is
// about observable behavior rather than an internal helper.
package security

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

var (
	enginePath string
	fakePath   string
	gitOK      bool
	shOK       bool
)

const syntheticKey = "AKIAQ7Z2M4X9B6N8V3KL"

func TestMain(m *testing.M) {
	if _, err := exec.LookPath("git"); err != nil {
		os.Exit(m.Run())
	}
	gitOK = true
	_, shErr := exec.LookPath("sh")
	shOK = shErr == nil

	dir, err := os.MkdirTemp("", "pushshield-security-*")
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
	if out, err := build(enginePath, "./cmd/pushshield"); err != nil {
		fmt.Fprintf(os.Stderr, "building engine: %v\n%s", err, out)
		os.Exit(1)
	}
	fakePath = filepath.Join(dir, "fakeengine"+strings.TrimPrefix(name, "pushshield"))
	if out, err := build(fakePath, "./internal/security/testdata/fakeengine"); err != nil {
		fmt.Fprintf(os.Stderr, "building fake engine: %v\n%s", err, out)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func moduleRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

func build(out, pkg string) ([]byte, error) {
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = moduleRoot()
	return cmd.CombinedOutput()
}

// fixture is a bare remote plus a clone, isolated from the developer's user
// configuration so a local allowlist cannot change the result.
type fixture struct {
	root    string
	bare    string
	work    string
	userCfg string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	if !gitOK {
		t.Skip("git unavailable")
	}
	root := t.TempDir()
	f := &fixture{
		root:    root,
		bare:    filepath.Join(root, "remote.git"),
		work:    filepath.Join(root, "work"),
		userCfg: filepath.Join(root, "user-config.json"),
	}
	f.git(root, "init", "--bare", "-b", "main", f.bare)
	f.git(root, "clone", f.bare, f.work)
	f.git(f.work, "config", "user.email", "security@example.com")
	f.git(f.work, "config", "user.name", "security")
	f.git(f.work, "config", "commit.gpgsign", "false")
	f.write("README.md", "clean\n")
	f.commit("initial")
	return f
}

func (f *fixture) env(extra ...string) []string {
	env := []string{
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"LC_ALL=C",
		"PUSHSHIELD_CONFIG=" + f.userCfg,
	}
	return append(env, extra...)
}

func (f *fixture) cmd(dir, name string, extra []string, args ...string) (string, int) {
	return f.cmdStdin(dir, name, extra, "", args...)
}

func (f *fixture) cmdStdin(dir, name string, extra []string, stdin string, args ...string) (string, int) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), f.env(extra...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return string(out), code
}

func (f *fixture) git(dir string, args ...string) string {
	out, code := f.cmd(dir, "git", nil, args...)
	if code != 0 {
		panic(fmt.Sprintf("git %s (exit %d): %s", strings.Join(args, " "), code, out))
	}
	return strings.TrimSpace(out)
}

func (f *fixture) write(name, content string) {
	p := filepath.Join(f.work, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		panic(err)
	}
}

func (f *fixture) commit(message string) string {
	f.git(f.work, "add", "-A")
	f.git(f.work, "commit", "-m", message)
	return f.git(f.work, "rev-parse", "HEAD")
}

func (f *fixture) engine(extra []string, args ...string) (string, int) {
	return f.cmd(f.work, enginePath, extra, args...)
}

// engineSplit keeps stdout and stderr apart so the JSON contract can be
// asserted on stdout while leaks are checked on both streams.
func (f *fixture) engineSplit(extra []string, args ...string) (string, string, int) {
	cmd := exec.Command(enginePath, args...)
	cmd.Dir = f.work
	cmd.Env = append(os.Environ(), f.env(extra...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return stdout.String(), stderr.String(), code
}

func (f *fixture) install(engine string, extra ...string) {
	args := append([]string{"--json", "install-hook", "--engine", engine}, extra...)
	out, code := f.engine(nil, args...)
	if code != 0 {
		panic("install-hook failed: " + out)
	}
}

func (f *fixture) push(extra []string, args ...string) (string, int) {
	return f.cmd(f.work, "git", extra, append([]string{"push"}, args...)...)
}

func (f *fixture) remoteRefs() string {
	return f.git(f.work, "ls-remote", "--heads", "origin")
}

func (f *fixture) report(t *testing.T) envelope {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.work, ".git", "pushshield", "last-report.json"))
	if err != nil {
		t.Fatalf("read last report: %v", err)
	}
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("parse last report: %v", err)
	}
	return env
}

type envelope struct {
	Command string `json:"command"`
	Result  string `json:"result"`
	Error   *struct {
		Code    string  `json:"code"`
		Message string  `json:"message"`
		Details *string `json:"details"`
	} `json:"error"`
	Scan *struct {
		Mode             string `json:"mode"`
		Incomplete       bool   `json:"incomplete"`
		UnscannedContent bool   `json:"unscannedContent"`
	} `json:"scan"`
	Findings []struct {
		RuleID        string  `json:"ruleId"`
		File          string  `json:"file"`
		Line          int     `json:"line"`
		Severity      string  `json:"severity"`
		Confidence    string  `json:"confidence"`
		Suppressed    bool    `json:"suppressed"`
		MaskedPreview *string `json:"maskedPreview"`
	} `json:"findings"`
	Warnings []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"warnings"`
	Hook *struct {
		Path    string `json:"path"`
		State   string `json:"state"`
		Managed bool   `json:"managed"`
	} `json:"hook"`
}

func decode(t *testing.T, out string) envelope {
	t.Helper()
	var env envelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("output is not one JSON document: %v\n%s", err, out)
	}
	return env
}

// TestNoVerifyBypassIsTheDocumentedLimitation records the one escape hatch Git
// itself owns. A hook cannot see a pushed ref when the user passes --no-verify,
// so this test asserts the limitation instead of pretending it is closed.
func TestNoVerifyBypassIsTheDocumentedLimitation(t *testing.T) {
	f := newFixture(t)
	f.install(enginePath)
	f.write("leak.env", "AWS_ACCESS_KEY_ID="+syntheticKey+"\n")
	f.commit("leak")

	out, code := f.push(nil, "-u", "origin", "main")
	if code == 0 {
		t.Fatalf("the hook must block a secret without --no-verify:\n%s", out)
	}

	out, code = f.push(nil, "--no-verify", "-u", "origin", "main")
	if code != 0 {
		t.Fatalf("--no-verify is Git's bypass and must still work: %s", out)
	}
	if !strings.Contains(f.remoteRefs(), "refs/heads/main") {
		t.Fatal("--no-verify push did not reach the remote")
	}
}

func TestConcurrentPushesAreEachBlocked(t *testing.T) {
	f := newFixture(t)
	f.install(enginePath)
	f.write("leak.env", "AWS_ACCESS_KEY_ID="+syntheticKey+"\n")
	f.commit("leak")
	for _, b := range []string{"b1", "b2", "b3"} {
		f.git(f.work, "branch", b)
	}

	var wg sync.WaitGroup
	results := make([]int, 3)
	for i, b := range []string{"b1", "b2", "b3"} {
		wg.Add(1)
		go func(i int, branch string) {
			defer wg.Done()
			_, code := f.push(nil, "origin", branch)
			results[i] = code
		}(i, b)
	}
	wg.Wait()

	for i, code := range results {
		if code == 0 {
			t.Fatalf("concurrent push %d was allowed", i)
		}
	}
	if refs := f.remoteRefs(); strings.Contains(refs, "b1") || strings.Contains(refs, "b2") || strings.Contains(refs, "b3") {
		t.Fatalf("a blocked concurrent push created a remote ref: %s", refs)
	}
}

func TestConcurrentHookInstallsRemainConsistent(t *testing.T) {
	f := newFixture(t)

	const workers = 8
	var wg sync.WaitGroup
	codes := make([]int, workers)
	outputs := make([]string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			outputs[i], codes[i] = f.engine(nil, "--json", "install-hook", "--engine", enginePath)
		}(i)
	}
	wg.Wait()
	for i, code := range codes {
		if code != 0 {
			t.Fatalf("concurrent install %d failed (exit %d): %s", i, code, outputs[i])
		}
	}

	out, code := f.engine(nil, "--json", "hook", "status")
	if code != 0 {
		t.Fatalf("hook status failed: %s", out)
	}
	env := decode(t, out)
	if env.Hook == nil || !env.Hook.Managed || env.Hook.State != "installed" {
		t.Fatalf("concurrent installs left inconsistent state: %+v", env.Hook)
	}

	out, code = f.engine(nil, "--json", "uninstall-hook")
	if code != 0 {
		t.Fatalf("uninstall after concurrent installs failed: %s", out)
	}
	if _, err := os.Lstat(filepath.Join(f.work, ".git", "hooks", "pre-push")); !os.IsNotExist(err) {
		t.Fatal("uninstall did not remove the managed hook")
	}
}

// TestEngineExitCodesFailClosed proves the shim allows only exit 0. Any other
// code — including one the engine never documents — is a block.
func TestEngineExitCodesFailClosed(t *testing.T) {
	cases := []struct {
		code    int
		allowed bool
	}{
		{0, true},
		{1, false},
		{2, false},
		{5, false},
		{10, false},
		{42, false},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("exit_%d", tc.code), func(t *testing.T) {
			f := newFixture(t)
			marker := filepath.Join(f.root, "engine-ran")
			f.install(fakePath)
			f.write("leak.env", "AWS_ACCESS_KEY_ID="+syntheticKey+"\n")
			f.commit("leak")

			env := []string{
				"FAKE_ENGINE_EXIT=" + fmt.Sprint(tc.code),
				"FAKE_ENGINE_MARKER=" + marker,
			}
			out, code := f.push(env, "-u", "origin", "main")
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("the engine configured in the hook did not run: %v\n%s", err, out)
			}
			if tc.allowed {
				if code != 0 {
					t.Fatalf("engine exit 0 must allow the push (exit %d): %s", code, out)
				}
				return
			}
			if code == 0 {
				t.Fatalf("engine exit %d must block the push", tc.code)
			}
			if !strings.Contains(out, "push blocked") {
				t.Fatalf("block message missing: %s", out)
			}
			if refs := f.remoteRefs(); strings.Contains(refs, "main") {
				t.Fatalf("a blocked push created a remote ref: %s", refs)
			}
		})
	}
}

func TestMissingEngineFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.install(fakePath)
	if err := os.Remove(fakePath); err != nil {
		t.Fatal(err)
	}
	f.write("leak.env", "AWS_ACCESS_KEY_ID="+syntheticKey+"\n")
	f.commit("leak")

	out, code := f.push(nil, "-u", "origin", "main")
	if code == 0 {
		t.Fatalf("a vanished engine must block the push: %s", out)
	}
	if !strings.Contains(out, "scanner not found") {
		t.Fatalf("expected an actionable missing-scanner message: %s", out)
	}
}

func TestChainedHookFailureSkipsEngineAndPreservesExit(t *testing.T) {
	f := newFixture(t)
	hooks := filepath.Join(f.work, ".git", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	chained := filepath.Join(hooks, "pre-push")
	if err := os.WriteFile(chained, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(f.root, "engine-ran")
	f.install(fakePath)
	f.write("leak.env", "AWS_ACCESS_KEY_ID="+syntheticKey+"\n")
	f.commit("leak")

	out, code := f.push([]string{"FAKE_ENGINE_MARKER=" + marker}, "-u", "origin", "main")
	if code == 0 {
		t.Fatalf("a failing user hook must still stop the push: %s", out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the engine must not run after a failed chained hook")
	}
}

func TestUnicodePathsAndRefsAreScanned(t *testing.T) {
	f := newFixture(t)
	f.install(enginePath)
	const file = "sécrets-日本語.env"
	const branch = "feat/ünïcode-日本"
	f.git(f.work, "checkout", "-b", branch)
	f.write(file, "AWS_ACCESS_KEY_ID="+syntheticKey+"\n")
	f.commit("leak")

	out, code := f.push(nil, "-u", "origin", branch)
	if code == 0 {
		t.Fatalf("unicode branch/file push was allowed: %s", out)
	}
	if !strings.Contains(out, "push blocked") {
		t.Fatalf("unexpected output: %s", out)
	}

	out, code = f.engine(nil, "--json", "scan", "--from=HEAD~1", "--to=HEAD")
	if code != 1 {
		t.Fatalf("expected exit 1 for a blocked scan, got %d: %s", code, out)
	}
	env := decode(t, out)
	if len(env.Findings) == 0 {
		t.Fatalf("no finding for unicode path: %s", out)
	}
	if env.Findings[0].File != file {
		t.Fatalf("file name mangled: got %q want %q", env.Findings[0].File, file)
	}
}

// TestHostileHookInputAlwaysBlocks feeds malformed pre-push lines to the engine
// and to the installed shim. A parse failure must never be read as "nothing to
// scan, therefore allow".
func TestHostileHookInputAlwaysBlocks(t *testing.T) {
	zero := strings.Repeat("0", 40)
	oid := strings.Repeat("a", 40)
	inputs := map[string]string{
		"garbage":            "this is not hook input\n",
		"bad-oid":            "refs/heads/main zzz refs/heads/main " + zero + "\n",
		"too-few-fields":     "refs/heads/main " + oid + "\n",
		"too-many-fields":    "refs/heads/main " + oid + " refs/heads/main " + zero + " extra\n",
		"local-ref-not-full": "main " + oid + " refs/heads/main " + zero + "\n",
		"delete-with-oid":    "(delete) " + oid + " refs/heads/gone " + zero + "\n",
		"ref-injection":      "refs/heads/main;rm -rf / " + oid + " refs/heads/main " + zero + "\n",
		"ref-newline":        "refs/heads/main\n" + oid + " refs/heads/main " + zero + "\n",
		"nul-in-ref":         "refs/heads/ma\x00in " + oid + " refs/heads/main " + zero + "\n",
		"remote-not-ref":     "refs/heads/main " + oid + " main " + zero + "\n",
		"huge-line":          strings.Repeat("x", 2<<20) + "\n",
	}
	for name, input := range inputs {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.install(enginePath)
			path := filepath.Join(f.root, "stdin.txt")
			if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
				t.Fatal(err)
			}
			out, code := f.engine(nil, "--json", "scan", "--hook", "--stdin-file", path)
			if code == 0 {
				t.Fatalf("malformed hook input was allowed (exit 0): %s", out)
			}
			env := decode(t, out)
			if env.Result != "error" || env.Error == nil || env.Error.Code != "E_USAGE" {
				t.Fatalf("expected a typed usage error, got %+v", env.Error)
			}

			if !shOK {
				return
			}
			hook := filepath.Join(f.work, ".git", "hooks", "pre-push")
			shimOut, shimCode := f.cmdStdin(f.work, "sh", nil, input, hook, "origin")
			if shimCode == 0 {
				t.Fatalf("the installed shim allowed malformed hook input: %s", shimOut)
			}
		})
	}
}

func TestSecretsNeverAppearInOutputs(t *testing.T) {
	f := newFixture(t)
	f.write("leak.env", "AWS_ACCESS_KEY_ID="+syntheticKey+"\n")
	f.commit("leak")

	reportPath := filepath.Join(f.work, ".git", "pushshield", "last-report.json")

	check := func(label, text string) {
		t.Helper()
		if strings.Contains(text, syntheticKey) {
			t.Fatalf("%s leaked the raw secret:\n%s", label, text)
		}
	}

	jsonOut, jsonErr, code := f.engineSplit(nil, "--json", "--verbose", "scan", "--from=HEAD~1", "--to=HEAD", "--report-file", reportPath)
	if code != 1 {
		t.Fatalf("expected blocked scan (exit 1), got %d: %s%s", code, jsonOut, jsonErr)
	}
	check("json+verbose stdout", jsonOut)
	check("json+verbose stderr", jsonErr)
	env := decode(t, jsonOut)
	if len(env.Findings) == 0 || env.Findings[0].MaskedPreview == nil {
		t.Fatalf("expected a masked preview, got %+v", env.Findings)
	}
	if *env.Findings[0].MaskedPreview == syntheticKey {
		t.Fatal("masked preview contains the full secret")
	}

	humanOut, humanErr, code := f.engineSplit(nil, "scan", "--from=HEAD~1", "--to=HEAD")
	if code != 1 {
		t.Fatalf("expected blocked human scan, got %d: %s%s", code, humanOut, humanErr)
	}
	check("human stdout", humanOut)
	check("human stderr", humanErr)

	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("explicit report file missing: %v", err)
	}
	check("report file", string(data))

	// An error path must not echo the input either: this secret-shaped value is
	// in an invalid OID position.
	bad := "refs/heads/main " + syntheticKey + " refs/heads/main " + strings.Repeat("0", 40) + "\n"
	badPath := filepath.Join(f.root, "bad-stdin.txt")
	if err := os.WriteFile(badPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := f.engineSplit(nil, "--json", "--verbose", "scan", "--hook", "--stdin-file", badPath)
	if code == 0 {
		t.Fatal("malformed input was allowed")
	}
	check("error stdout", out)
	check("error stderr", errOut)
}

func TestRepoConfigCannotWeakenDetection(t *testing.T) {
	f := newFixture(t)
	f.install(enginePath)
	// Every one of these relaxations is repository-controlled and must be
	// rejected or ignored.
	f.write(".pushshield.json", `{
	  "policy": {"blockSeverities": [], "minConfidence": "low", "failClosed": false},
	  "detection": {"entropy": false, "contextAnalysis": false, "strictLargeFiles": false, "maxCommits": 100000},
	  "allowlist": {"rules": ["aws-access-key-id"], "paths": ["leak.env"]},
	  "report": {"writeLastReport": false}
	}`)
	f.write("leak.env", "AWS_ACCESS_KEY_ID="+syntheticKey+"\n")
	f.commit("hostile config and leak")

	out, code := f.push(nil, "-u", "origin", "main")
	if code == 0 {
		t.Fatalf("repository configuration weakened enforcement: %s", out)
	}

	out, code = f.engine(nil, "--json", "scan", "--from=HEAD~1", "--to=HEAD")
	if code != 1 {
		t.Fatalf("expected blocked scan, got %d: %s", code, out)
	}
	env := decode(t, out)
	rejected := false
	for _, w := range env.Warnings {
		if w.Code == "repo-relaxation-rejected" {
			rejected = true
		}
	}
	if !rejected {
		t.Fatalf("repository relaxations were not reported: %+v", env.Warnings)
	}
}

func TestOversizedAddedLineBlocksByDefault(t *testing.T) {
	f := newFixture(t)
	f.install(enginePath)
	f.write("big.txt", strings.Repeat("A", 100*1024)+syntheticKey+"\n")
	f.commit("oversized line")

	out, code := f.push(nil, "-u", "origin", "main")
	if code == 0 {
		t.Fatalf("oversized unscanned content was allowed: %s", out)
	}
	rep := f.report(t)
	if rep.Scan == nil || !rep.Scan.UnscannedContent {
		t.Fatalf("report did not record unscanned content: %+v", rep.Scan)
	}
}

func TestBinaryCredentialContainerBlocksButImageDoesNot(t *testing.T) {
	f := newFixture(t)
	f.install(enginePath)

	// A plain image is a normal binary: skipped with a warning, still allowed.
	f.write("assets/logo.png", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	f.commit("image")
	if out, code := f.push(nil, "-u", "origin", "main"); code != 0 {
		t.Fatalf("an ordinary image must not block: %s", out)
	}

	// A binary key container cannot be decoded, so it must fail closed.
	f.write("keys/store.p12", "\x30\x82\x01\x00\x00binary-key-material\x00")
	f.commit("key container")
	out, code := f.push(nil, "origin", "main")
	if code == 0 {
		t.Fatalf("a binary credential container was allowed: %s", out)
	}
	rep := f.report(t)
	if rep.Scan == nil || !rep.Scan.UnscannedContent {
		t.Fatalf("report did not record unscanned content: %+v", rep.Scan)
	}
}

func TestSymlinkedWorkingTreeEntryIsNotRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs privileges on Windows")
	}
	f := newFixture(t)
	f.install(enginePath)
	target := filepath.Join(f.root, "outside.txt")
	if err := os.WriteFile(target, []byte("AWS_ACCESS_KEY_ID="+syntheticKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(f.work, "link.txt")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	f.commit("symlink")
	out, code := f.engine(nil, "--json", "scan", "--from=HEAD~1", "--to=HEAD")
	if code != 0 {
		t.Fatalf("scanning a symlink must not read outside the repository: %d\n%s", code, out)
	}
}
