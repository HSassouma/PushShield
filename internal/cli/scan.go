package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/pushshield/pushshield/internal/allowlist"
	"github.com/pushshield/pushshield/internal/config"
	"github.com/pushshield/pushshield/internal/diffscan"
	"github.com/pushshield/pushshield/internal/gitx"
	"github.com/pushshield/pushshield/internal/hook"
	"github.com/pushshield/pushshield/internal/logging"
	"github.com/pushshield/pushshield/internal/policy"
	"github.com/pushshield/pushshield/internal/pushscope"
	"github.com/pushshield/pushshield/internal/report"
	"github.com/pushshield/pushshield/internal/rules"
	"github.com/pushshield/pushshield/internal/scanner"
	"github.com/pushshield/pushshield/internal/version"
)

// errBlocked signals exit 1 after the report has already been emitted.
var errBlocked = errors.New("blocked")

func (a *App) openRepo(ctx context.Context) (*gitx.Runner, *gitx.Repo, *ExitError) {
	dir := a.WorkDir
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, nil, &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: "cannot determine working directory"}
		}
		dir = wd
	}
	runner, err := gitx.New(dir)
	if err != nil {
		return nil, nil, ErrGitNotFound(err)
	}
	repo, err := gitx.Discover(ctx, runner)
	if err != nil {
		if gitx.IsNotARepo(err) {
			return nil, nil, ErrNotARepo(err)
		}
		return nil, nil, ErrGit(err)
	}
	runner.Dir = repo.Root
	return runner, repo, nil
}

func (a *App) cmdScan(ctx context.Context, g Globals, args []string) error {
	start := time.Now()
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	hookMode := fs.Bool("hook", false, "")
	remote := fs.String("remote", "origin", "")
	stdinFile := fs.String("stdin-file", "", "")
	from := fs.String("from", "", "")
	to := fs.String("to", "", "")
	showScope := fs.Bool("show-scope", false, "")
	reportFile := fs.String("report-file", "", "")
	noPreview := fs.Bool("no-preview", false, "")
	if err := fs.Parse(args); err != nil {
		return ErrUsage("%v", err)
	}
	if fs.NArg() > 0 {
		return ErrUsage("unexpected argument %q", fs.Arg(0))
	}

	runner, repo, exitErr := a.openRepo(ctx)
	if exitErr != nil {
		return exitErr
	}
	cfg, err := a.loadConfig(repo.Root)
	if err != nil {
		return err
	}
	if *noPreview {
		cfg.IncludePreview = false
	}
	if *reportFile != "" {
		abs, err := filepath.Abs(*reportFile)
		if err != nil {
			return ErrUsage("invalid --report-file: %v", err)
		}
		if !withinDir(repo.GitDir, abs) {
			return ErrUsage("--report-file must be inside the git directory (%s)", repo.GitDir)
		}
	}

	registry, err := rules.Default()
	if err != nil {
		return &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: "rule registry is invalid", Details: err.Error()}
	}
	allow, err := allowlist.Load(repo.Root,
		allowlist.Config{Paths: cfg.AllowPaths, Rules: cfg.AllowRules, Values: cfg.AllowValues},
		allowlist.Config{Paths: cfg.RepoAllowPaths, Rules: cfg.RepoAllowRules, Values: cfg.RepoAllowValues, RepoSourced: true},
	)
	if err != nil {
		return ErrConfig(err)
	}

	mode := "cli"
	var scope *pushscope.Scope
	if *hookMode {
		mode = "hook"
		var r io.Reader = a.Stdin
		if *stdinFile != "" {
			f, err := os.Open(*stdinFile)
			if err != nil {
				return ErrUsage("cannot read --stdin-file: %v", err)
			}
			defer f.Close()
			r = f
		}
		updates, err := pushscope.ParseStdin(r)
		if err != nil {
			return ErrUsage("%v", err)
		}
		resolver := &pushscope.Resolver{Runner: runner, Remote: *remote, MaxCommits: cfg.MaxCommits}
		scope, err = resolver.Resolve(ctx, updates)
		if err != nil {
			return ErrGit(err)
		}
	} else {
		s, err := pushscope.FromCLI(ctx, runner, *from, *to, cfg.MaxCommits)
		if err != nil {
			if errors.Is(err, pushscope.ErrNoUpstream) {
				return ErrUsage("current branch has no upstream; pass --from/--to or push from a tracked branch")
			}
			return ErrGit(err)
		}
		scope = s
	}

	branch, head := a.repoState(ctx, runner)
	repoObj := &report.Repository{Root: repo.Root, GitDir: repo.GitDir, Branch: branch, Head: head}
	if *hookMode {
		repoObj.Remote = remote
	}

	// --show-scope is a preview: resolve the range, report it, and do not run
	// detection. It must never overwrite the last real scan report.
	scopeOnly := *showScope

	// Stream the per-commit diffs in one process.
	var commits []diffscan.CommitStat
	stats := diffscan.Stats{}
	var result *scanner.Result
	if scopeOnly {
		result = &scanner.Result{Findings: []report.Finding{}, Warnings: []report.Warning{}}
	} else if len(scope.Commits) > 0 {
		stream, err := runner.Stream(ctx, diffArgs(scope.Commits)...)
		if err != nil {
			return ErrGit(err)
		}
		res, scanErr := scanner.Run(stream.Stdout, scanner.Options{
			Cfg: cfg, Registry: registry, Allow: allow, Log: a.Log,
			OnCommit: func(cs diffscan.CommitStat) { commits = append(commits, cs) },
		})
		waitErr := stream.Wait()
		stream.Close()
		if scanErr != nil {
			return ErrIncomplete("diff stream could not be parsed: " + sanitize(scanErr))
		}
		if waitErr != nil {
			// Partial output is not trustworthy: fail closed.
			return ErrIncomplete("git log failed while streaming the push range: " + sanitize(waitErr))
		}
		if len(commits) != len(scope.Commits) {
			// Every resolved commit must produce exactly one diff record. A
			// short stream means part of the push was never examined.
			stats = res.Stats
			stats.Incomplete = true
			stats.Warnings = append(stats.Warnings, diffscan.Warning{
				Code: "commit-stream-mismatch",
				Message: fmt.Sprintf("resolved %d commits but the diff stream produced %d commit records; scan is incomplete",
					len(scope.Commits), len(commits)),
			})
			result = &scanner.Result{Findings: res.Findings, Warnings: res.Warnings, Stats: stats, Suppressed: res.Suppressed}
		} else {
			result = res
			stats = res.Stats
		}
	} else {
		result = &scanner.Result{Findings: []report.Finding{}, Warnings: []report.Warning{}}
	}

	// Assemble the envelope.
	env := report.NewEnvelope(report.CommandScan, version.Version)
	env.Repository = repoObj
	if scopeOnly {
		env.Scan = buildScopeObject(mode, scope, cfg)
		env.Warnings = append(env.Warnings, report.Warning{
			Code: "scope-only", Message: "Scope preview only; detection was not run.",
		})
	} else {
		env.Scan = buildScanObject(mode, scope, commits, stats, cfg)
	}
	env.Findings = result.Findings
	for _, w := range stats.Warnings {
		env.Warnings = append(env.Warnings, toReportWarning(w))
	}
	for _, w := range scope.Warnings {
		env.Warnings = append(env.Warnings, report.Warning{Code: "scope-warning", Message: w})
	}
	for _, w := range cfg.Warnings {
		env.Warnings = append(env.Warnings, report.Warning{Code: w.Code, Message: w.Message})
	}
	for _, w := range allow.Warnings {
		env.Warnings = append(env.Warnings, report.Warning{Code: w.Code, Message: w.Message})
	}
	for _, w := range result.Warnings {
		env.Warnings = append(env.Warnings, w)
	}

	blocked := false
	if scopeOnly {
		// A preview never blocks and never claims a scan ran.
		summary := report.Summary{}
		suppressed := 0
		env.Summary = &summary
		env.Suppressed = &suppressed
		env.Policy = &report.Policy{
			BlockSeverities: cfg.BlockSeverities,
			MinConfidence:   cfg.MinConfidence,
			FailClosed:      cfg.FailClosed,
			Blocked:         false,
			ConfigSources:   cfg.Sources,
		}
		env.Result = report.ResultAllowed
	} else {
		pol := policy.Policy{
			BlockSeverities:  cfg.BlockSeverities,
			MinConfidence:    cfg.MinConfidence,
			FailClosed:       cfg.FailClosed,
			StrictLargeFiles: cfg.StrictLargeFiles,
		}
		var reason *string
		var summary report.Summary
		blocked, reason, summary = pol.Evaluate(env.Findings, env.Scan.Incomplete, env.Scan.UnscannedContent)
		env.Summary = &summary
		env.Suppressed = &result.Suppressed
		env.Policy = &report.Policy{
			BlockSeverities: cfg.BlockSeverities,
			MinConfidence:   cfg.MinConfidence,
			FailClosed:      cfg.FailClosed,
			Blocked:         blocked,
			BlockReason:     reason,
			ConfigSources:   cfg.Sources,
		}
		env.Result = report.ResultAllowed
		if blocked {
			env.Result = report.ResultBlocked
		}
	}
	for _, r := range cfg.Relaxations {
		env.Policy.Relaxations = append(env.Policy.Relaxations, report.Relaxation{
			Key: r.Key, From: r.From, To: r.To, Source: r.Source,
		})
	}
	env.DurationMs = time.Since(start).Milliseconds()
	env.GeneratedAt = time.Now().UTC().Format(time.RFC3339)

	// Write the report file before printing, so the extension can never read a
	// report newer than the exit code it observed. An implicit last-report write
	// is skipped for a scope preview so it cannot erase the last real report.
	if *reportFile != "" || (!scopeOnly && cfg.WriteLastReport) {
		path := *reportFile
		if path == "" {
			path = hook.ReportPath(repo.GitDir)
		}
		data, err := env.Marshal()
		if err != nil {
			return &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: "cannot encode report"}
		}
		if err := report.WriteFile(path, data); err != nil {
			a.Log.Warn("could not write report file", logging.Path(path))
			if *reportFile != "" {
				// An explicitly requested artifact is part of the command's
				// contract; never report success when it is missing.
				return &ExitError{
					Code: "E_INTERNAL", Exit: ExitInternal,
					Message: "cannot write --report-file", Details: sanitize(err),
				}
			}
			// A report-file failure must not turn a block into a pass.
		}
	}

	if g.JSON {
		a.writeJSON(env)
	} else if scopeOnly {
		a.renderScope(repoObj, scope, mode)
	} else {
		a.renderScan(env, g)
	}
	if blocked {
		return errBlocked
	}
	return nil
}

// buildScopeObject describes a resolved scope without detection telemetry.
func buildScopeObject(mode string, scope *pushscope.Scope, cfg *config.Effective) *report.Scan {
	s := &report.Scan{
		Mode:     mode,
		Strategy: scope.Strategy,
		Refs:     []report.RefInfo{},
		Commits:  []report.CommitInfo{},
		Limits: report.Limits{
			MaxCommits:    cfg.MaxCommits,
			MaxPatchBytes: cfg.MaxPatchBytes,
			MaxFileBytes:  cfg.MaxFileBytes,
			MaxLineBytes:  cfg.MaxLineBytes,
		},
		Truncated:  scope.Truncated,
		Incomplete: scope.Incomplete,
	}
	for _, u := range scope.Updates {
		s.Refs = append(s.Refs, report.RefInfo{
			LocalRef: u.LocalRef, LocalOID: u.LocalOID,
			RemoteRef: u.RemoteRef, RemoteOID: u.RemoteOID,
			Type: u.Type, CommitsResolved: len(u.Commits),
		})
	}
	for _, oid := range scope.Commits {
		s.Commits = append(s.Commits, report.CommitInfo{SHA: oid, ShortSHA: shortSHA(oid)})
	}
	return s
}

// withinDir reports whether p is dir or lies beneath it. It compares by file
// identity rather than by string prefix so that the same directory reached
// through a symlink (macOS /var -> /private/var), a Windows 8.3 short name, or
// different letter case is still recognised. Ancestors that do not exist yet
// are skipped: the report file's parent may be created by the write itself.
func withinDir(dir, p string) bool {
	dirAbs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	pAbs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	dirInfo, err := os.Stat(dirAbs)
	if err != nil || !dirInfo.IsDir() {
		return false
	}
	if pInfo, err := os.Stat(pAbs); err == nil && os.SameFile(pInfo, dirInfo) {
		return true
	}
	for cur := filepath.Dir(pAbs); ; {
		if info, err := os.Stat(cur); err == nil {
			if os.SameFile(info, dirInfo) {
				return true
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func (a *App) repoState(ctx context.Context, runner *gitx.Runner) (*string, *string) {
	var branch, head *string
	if b, err := runner.RunString(ctx, "symbolic-ref", "--short", "HEAD"); err == nil && b != "" {
		branch = &b
	}
	if h, err := runner.RunString(ctx, "rev-parse", "HEAD"); err == nil && h != "" {
		head = &h
	}
	return branch, head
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

func buildScanObject(mode string, scope *pushscope.Scope, commits []diffscan.CommitStat, stats diffscan.Stats, cfg *config.Effective) *report.Scan {
	s := &report.Scan{
		Mode:                mode,
		Strategy:            scope.Strategy,
		Refs:                []report.RefInfo{},
		Commits:             []report.CommitInfo{},
		CommitsScanned:      len(commits),
		FilesInspected:      stats.FilesInspected,
		AddedLinesInspected: stats.AddedLinesInspected,
		PatchBytes:          stats.PatchBytes,
		Limits: report.Limits{
			MaxCommits:    cfg.MaxCommits,
			MaxPatchBytes: cfg.MaxPatchBytes,
			MaxFileBytes:  cfg.MaxFileBytes,
			MaxLineBytes:  cfg.MaxLineBytes,
		},
		Truncated:        stats.Truncated || scope.Truncated,
		Incomplete:       stats.Incomplete || scope.Incomplete,
		UnscannedContent: stats.Unscanned,
	}
	for _, u := range scope.Updates {
		s.Refs = append(s.Refs, report.RefInfo{
			LocalRef: u.LocalRef, LocalOID: u.LocalOID,
			RemoteRef: u.RemoteRef, RemoteOID: u.RemoteOID,
			Type: u.Type, CommitsResolved: len(u.Commits),
		})
	}
	byOID := make(map[string]diffscan.CommitStat, len(commits))
	for _, c := range commits {
		byOID[c.SHA] = c
	}
	for _, oid := range scope.Commits {
		c, ok := byOID[oid]
		if !ok {
			continue
		}
		s.Commits = append(s.Commits, report.CommitInfo{
			SHA: c.SHA, ShortSHA: shortSHA(c.SHA), Date: c.Date,
			FilesChanged: c.FilesChanged, AddedLines: c.AddedLines,
		})
	}
	return s
}

func shortSHA(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

func toReportWarning(w diffscan.Warning) report.Warning {
	out := report.Warning{Code: w.Code, Message: w.Message}
	if w.File != "" {
		f := w.File
		out.File = &f
	}
	if w.Commit != "" {
		c := w.Commit
		out.Commit = &c
	}
	return out
}

// renderScope prints the resolved scope without running detection.
func (a *App) renderScope(repo *report.Repository, scope *pushscope.Scope, mode string) {
	fmt.Fprintf(a.Stdout, "repository: %s\n", repo.Root)
	fmt.Fprintf(a.Stdout, "mode: %s  strategy: %s\n", mode, scope.Strategy)
	for _, u := range scope.Updates {
		fmt.Fprintf(a.Stdout, "ref %s (%s) %s..%s -> %d commit(s)\n",
			u.LocalRef, u.Type, shortSHA(u.RemoteOID), shortSHA(u.LocalOID), len(u.Commits))
	}
	fmt.Fprintf(a.Stdout, "commits: %d\n", len(scope.Commits))
	for _, c := range scope.Commits {
		fmt.Fprintf(a.Stdout, "  %s\n", c)
	}
	if scope.Truncated {
		fmt.Fprintln(a.Stdout, "warning: scope was truncated by maxCommits")
	}
}
