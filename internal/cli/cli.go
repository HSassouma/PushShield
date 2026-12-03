// Package cli implements the command surface: parsing, exit-code mapping,
// output-mode selection and the one place a panic is recovered.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/pushshield/pushshield/internal/config"
	"github.com/pushshield/pushshield/internal/logging"
	"github.com/pushshield/pushshield/internal/report"
	"github.com/pushshield/pushshield/internal/version"
)

// Exit codes from the JSON contract.
const (
	ExitAllowed    = 0
	ExitBlocked    = 1
	ExitUsage      = 2
	ExitConfig     = 3
	ExitGit        = 4
	ExitIncomplete = 5
	ExitHook       = 6
	ExitInternal   = 10
)

// ExitError is a typed failure mapped to one exit code and one error code.
type ExitError struct {
	Code    string
	Exit    int
	Message string
	Details string
}

func (e *ExitError) Error() string { return e.Message }

// Constructors for the documented error codes.
func ErrUsage(format string, args ...any) *ExitError {
	return &ExitError{Code: "E_USAGE", Exit: ExitUsage, Message: fmt.Sprintf(format, args...)}
}

func ErrConfig(err error) *ExitError {
	return &ExitError{Code: "E_CONFIG_INVALID", Exit: ExitConfig, Message: err.Error()}
}

func ErrNotARepo(err error) *ExitError {
	return &ExitError{Code: "E_NOT_A_REPO", Exit: ExitGit, Message: "not inside a Git repository", Details: sanitize(err)}
}

func ErrGitNotFound(err error) *ExitError {
	return &ExitError{Code: "E_GIT_NOT_FOUND", Exit: ExitGit, Message: "the git executable is not available", Details: sanitize(err)}
}

func ErrGit(err error) *ExitError {
	return &ExitError{Code: "E_GIT_COMMAND_FAILED", Exit: ExitGit, Message: "a git command failed", Details: sanitize(err)}
}

func ErrIncomplete(msg string) *ExitError {
	return &ExitError{Code: "E_SCAN_INCOMPLETE", Exit: ExitIncomplete, Message: msg}
}

func ErrHookConflict(msg, details string) *ExitError {
	return &ExitError{Code: "E_HOOK_CONFLICT", Exit: ExitHook, Message: msg, Details: details}
}

func ErrHookUnsafe(msg, details string) *ExitError {
	return &ExitError{Code: "E_HOOK_UNSAFE_PATH", Exit: ExitHook, Message: msg, Details: details}
}

func sanitize(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > 500 {
		s = s[:500] + "…"
	}
	return s
}

// Globals are flags accepted on every command.
type Globals struct {
	JSON    bool
	Verbose bool
	NoColor bool
}

// App holds the process boundary.
type App struct {
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	WorkDir string
	Log     *logging.Logger
}

// NewApp builds the default application.
func NewApp() *App {
	return &App{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Log: logging.New(os.Stderr, logging.LevelError)}
}

// Run executes one invocation and returns the process exit code.
func (a *App) Run(ctx context.Context, argv []string) (code int) {
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			// Never include payload content in a recovered panic.
			a.Log.Error("internal panic recovered", logging.Str("class", fmt.Sprintf("%T", r)))
			fmt.Fprintln(a.Stderr, "pushshield: internal error (panic recovered)")
			code = ExitInternal
		}
	}()

	globals, rest, err := extractGlobals(argv)
	if err != nil {
		return a.fail(globals, report.CommandScan, start, err)
	}
	if globals.Verbose {
		a.Log.SetLevel(logging.LevelDebug)
	}
	if len(rest) == 0 {
		a.printHelp()
		return ExitAllowed
	}

	cmd := rest[0]
	args := rest[1:]
	a.Log.Debug("command", logging.Str("name", cmd))

	switch cmd {
	case "help", "--help", "-h":
		a.printHelp()
		return ExitAllowed
	case "version":
		return a.cmdVersion(globals, start, args)
	case "scan":
		return a.runCommand(globals, report.CommandScan, start, func() error { return a.cmdScan(ctx, globals, args) })
	case "install-hook":
		return a.runCommand(globals, report.CommandInstallHook, start, func() error { return a.cmdInstallHook(ctx, globals, args) })
	case "uninstall-hook":
		return a.runCommand(globals, report.CommandUninstallHook, start, func() error { return a.cmdUninstallHook(ctx, globals, args) })
	case "hook":
		return a.runCommand(globals, report.CommandInstallHook, start, func() error { return a.cmdHook(ctx, globals, args) })
	case "config":
		return a.runCommand(globals, report.CommandConfig, start, func() error { return a.cmdConfig(ctx, globals, args) })
	default:
		return a.fail(globals, report.CommandScan, start, ErrUsage("unknown command %q", cmd))
	}
}

func (a *App) runCommand(globals Globals, command string, start time.Time, fn func() error) int {
	err := fn()
	if err == nil {
		return ExitAllowed
	}
	if errors.Is(err, errBlocked) {
		return ExitBlocked
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		return a.fail(globals, command, start, ee)
	}
	// Unexpected errors are internal, and fail closed in hook context.
	return a.fail(globals, command, start, &ExitError{
		Code: "E_INTERNAL", Exit: ExitInternal, Message: "internal error", Details: sanitize(err),
	})
}

// fail emits the error in the selected mode and returns its exit code.
func (a *App) fail(globals Globals, command string, start time.Time, err error) int {
	ee := &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: sanitize(err)}
	var typed *ExitError
	if errors.As(err, &typed) {
		ee = typed
	}
	if globals.JSON {
		env := report.NewEnvelope(command, version.Version)
		env.Result = report.ResultError
		env.DurationMs = time.Since(start).Milliseconds()
		errObj := &report.ErrorObject{Code: ee.Code, Message: ee.Message}
		if ee.Details != "" {
			d := ee.Details
			errObj.Details = &d
		}
		env.Error = errObj
		a.writeJSON(env)
	} else {
		fmt.Fprintf(a.Stderr, "pushshield: %s: %s\n", ee.Code, ee.Message)
		if ee.Details != "" {
			fmt.Fprintf(a.Stderr, "  %s\n", ee.Details)
		}
	}
	return ee.Exit
}

func (a *App) writeJSON(env *report.Envelope) {
	data, err := env.Marshal()
	if err != nil {
		fmt.Fprintln(a.Stderr, "pushshield: failed to encode report")
		return
	}
	a.Stdout.Write(data)
	a.Stdout.Write([]byte("\n"))
}

func (a *App) cmdVersion(g Globals, start time.Time, args []string) int {
	if len(args) > 0 {
		return a.fail(g, report.CommandVersion, start, ErrUsage("unexpected argument %q", args[0]))
	}
	env := report.NewEnvelope(report.CommandVersion, version.Version)
	env.Result = report.ResultAllowed
	env.DurationMs = time.Since(start).Milliseconds()
	env.Build = &report.BuildObject{
		Commit: version.Commit, Date: version.Date,
		GoVersion: version.GoVersion(), Platform: version.Platform(),
	}
	if g.JSON {
		a.writeJSON(env)
		return ExitAllowed
	}
	fmt.Fprintln(a.Stdout, version.String())
	return ExitAllowed
}

func (a *App) printHelp() {
	fmt.Fprint(a.Stdout, `pushshield — local-first push protection

Usage:
  pushshield <command> [flags]

Commands:
  version              Print engine version and build metadata.
  scan                 Scan the commits the next push would send.
  install-hook         Install or refresh the managed pre-push hook.
  uninstall-hook       Remove only a PushShield-managed hook.
  hook status          Report hook health.
  config get <key>     Print a configuration value.
  config set <key> <v> Write a configuration value.
  config list          List effective configuration.
  help                 Show this help.

Global flags:
  --json               Emit exactly one JSON document on stdout.
  --verbose            Log diagnostics to stderr.
  --no-color           Disable color (NO_COLOR is also honored).

Scan flags:
  --hook               Read the push range from Git's pre-push stdin.
  --remote=<name>      Remote name for scope resolution (default origin).
  --stdin-file=<path>  Read hook input from a file (testing).
  --from=<rev>         CLI scope start revision.
  --to=<rev>           CLI scope end revision (default HEAD).
  --show-scope         Print resolved scope without running detection.
  --report-file=<p>    Write the JSON report to this path.
  --no-preview         Omit masked previews from every output.

Hook flags:
  install-hook         [--force] [--hook-path=<dir>] [--engine=<path>]
  uninstall-hook
  hook status

Exit codes: 0 allowed, 1 blocked, 2 usage, 3 config, 4 git/repository,
            5 incomplete scan, 6 hook conflict, 10 internal.
`)
}

// extractGlobals removes global flags wherever they appear.
func extractGlobals(argv []string) (Globals, []string, error) {
	var g Globals
	out := make([]string, 0, len(argv))
	for _, arg := range argv {
		switch {
		case arg == "--json":
			g.JSON = true
		case arg == "--verbose" || arg == "-v":
			g.Verbose = true
		case arg == "--no-color":
			g.NoColor = true
		case arg == "--version" && len(out) == 0:
			out = append(out, "version")
		case strings.HasPrefix(arg, "--"):
			// Command flags are validated by each command's FlagSet.
			out = append(out, arg)
		default:
			out = append(out, arg)
		}
	}
	return g, out, nil
}

// useColor reports whether ANSI color is appropriate.
func (a *App) useColor(g Globals) bool {
	if g.NoColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := a.Stdout.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

// loadConfig loads the effective configuration for a repository root.
func (a *App) loadConfig(repoRoot string) (*config.Effective, error) {
	cfg, err := config.Load(repoRoot)
	if err != nil {
		return nil, ErrConfig(err)
	}
	return cfg, nil
}
