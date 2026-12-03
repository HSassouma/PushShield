// Package gitx runs Git safely: no shell, argv arrays only, a hardened
// environment, a mandatory timeout and sanitized errors.
package gitx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// DefaultTimeout bounds every Git invocation.
const DefaultTimeout = 30 * time.Second

// Error is a typed Git failure. Args are sanitized (the argv we built), never
// raw repository content beyond paths already validated by callers.
type Error struct {
	Args     []string
	ExitCode int
	Stderr   string
	Err      error
}

func (e *Error) Error() string {
	msg := fmt.Sprintf("git %s failed", strings.Join(e.Args, " "))
	if e.ExitCode > 0 {
		msg += fmt.Sprintf(" (exit %d)", e.ExitCode)
	}
	if e.Stderr != "" {
		msg += ": " + e.Stderr
	}
	return msg
}

func (e *Error) Unwrap() error { return e.Err }

// Runner executes Git in a fixed working directory.
type Runner struct {
	Dir     string
	GitPath string
	Timeout time.Duration

	// Commands counts spawned Git processes (test telemetry).
	Commands int
}

// New returns a runner for dir. The Git executable is resolved once, to an
// absolute path, so later PATH changes cannot redirect it.
func New(dir string) (*Runner, error) {
	git, err := exec.LookPath("git")
	if err != nil {
		return nil, &Error{Args: []string{"lookpath"}, Err: err}
	}
	abs, err := filepath.Abs(git)
	if err != nil {
		abs = git
	}
	return &Runner{Dir: dir, GitPath: abs, Timeout: DefaultTimeout}, nil
}

// hardenedEnv returns the environment with Git behaviour pinned.
func hardenedEnv() []string {
	blocked := map[string]bool{
		"GIT_EXTERNAL_DIFF": true,
		"GIT_DIFF_OPTS":     true,
		"GIT_PAGER":         true,
		"GIT_EDITOR":        true,
		"GIT_ASKPASS":       true,
		"GIT_TRACE":         true,
		"GIT_TRACE2":        true,
		"GIT_TRACE_PACKET":  true,
	}
	var env []string
	for _, kv := range os.Environ() {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if blocked[name] || strings.HasPrefix(name, "GIT_TRACE") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_PAGER=cat",
		"LC_ALL=C",
	)
	return env
}

// Run executes git with args. The context bounds execution; the runner timeout
// is applied on top of the caller's context.
func (r *Runner) Run(ctx context.Context, args ...string) ([]byte, error) {
	return r.RunInput(ctx, nil, args...)
}

// RunInput executes git with args and the given stdin. It is used for batch
// object verification without spawning one process per object.
func (r *Runner) RunInput(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, r.GitPath, args...)
	cmd.Dir = r.Dir
	cmd.Env = hardenedEnv()
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	r.Commands++

	if err := cmd.Run(); err != nil {
		code := -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		if cctx.Err() != nil {
			return nil, &Error{Args: args, ExitCode: code, Stderr: "timed out", Err: cctx.Err()}
		}
		return nil, &Error{Args: args, ExitCode: code, Stderr: sanitizeStderr(stderr.String()), Err: err}
	}
	return stdout.Bytes(), nil
}

// Stream starts git and returns its stdout pipe plus a Wait function. The
// caller must Close the stream; Wait is safe to call once after EOF.
type Stream struct {
	cmd    *exec.Cmd
	Stdout io.ReadCloser
	stderr *bytes.Buffer
	cancel context.CancelFunc
}

// Stream runs git with args and exposes stdout for streaming.
func (r *Runner) Stream(ctx context.Context, args ...string) (*Stream, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	cmd := exec.CommandContext(cctx, r.GitPath, args...)
	cmd.Dir = r.Dir
	cmd.Env = hardenedEnv()
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, &Error{Args: args, Err: err}
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, &Error{Args: args, Err: err}
	}
	r.Commands++
	return &Stream{cmd: cmd, Stdout: stdout, stderr: stderr, cancel: cancel}, nil
}

// Close releases resources and kills the process if it is still running.
func (s *Stream) Close() {
	s.cancel()
	if s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	_ = s.cmd.Wait()
}

// Wait waits for the process and reports a non-zero exit as an Error.
func (s *Stream) Wait() error {
	err := s.cmd.Wait()
	s.cancel()
	if err != nil {
		code := -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		return &Error{ExitCode: code, Stderr: sanitizeStderr(s.stderr.String()), Err: err}
	}
	return nil
}

// RunString runs git and returns trimmed stdout.
func (r *Runner) RunString(ctx context.Context, args ...string) (string, error) {
	out, err := r.Run(ctx, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

func sanitizeStderr(s string) string {
	s = strings.TrimSpace(s)
	// Bound the message so a hostile repository cannot flood the report.
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

// Repo describes a discovered repository.
type Repo struct {
	Root      string
	GitDir    string
	CommonDir string
}

// Discover resolves the repository root and git directories, including linked
// worktrees.
func Discover(ctx context.Context, r *Runner) (*Repo, error) {
	top, err := r.RunString(ctx, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, err
	}
	gitDir, err := r.RunString(ctx, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return nil, err
	}
	common, err := r.RunString(ctx, "rev-parse", "--git-common-dir")
	if err != nil {
		return nil, err
	}
	root, err := filepath.Abs(top)
	if err != nil {
		root = top
	}
	if !filepath.IsAbs(common) {
		common = filepath.Join(root, common)
	}
	if abs, err := filepath.Abs(common); err == nil {
		common = abs
	}
	return &Repo{Root: root, GitDir: gitDir, CommonDir: common}, nil
}

// HooksDir resolves the hooks directory honouring core.hooksPath and worktrees.
func (r *Runner) HooksDir(ctx context.Context) (string, error) {
	p, err := r.RunString(ctx, "rev-parse", "--git-path", "hooks")
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(r.Dir, p)
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return p, nil
}

// IsZeroOID reports whether an object ID is the all-zero "no such ref" value.
// Only full-length (SHA-1 or SHA-256) OIDs qualify: a short run of zeros is not
// a valid object ID and must not be treated as one.
func IsZeroOID(oid string) bool {
	if len(oid) != 40 && len(oid) != 64 {
		return false
	}
	for _, c := range oid {
		if c != '0' {
			return false
		}
	}
	return true
}

// SplitNUL splits NUL-delimited Git output, dropping a trailing empty field.
func SplitNUL(b []byte) []string {
	s := string(b)
	s = strings.TrimSuffix(s, "\x00")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x00")
}

// IsNotARepo classifies the common "not a repository" failure.
func IsNotARepo(err error) bool {
	var ge *Error
	if errors.As(err, &ge) {
		return strings.Contains(ge.Stderr, "not a git repository")
	}
	return false
}
