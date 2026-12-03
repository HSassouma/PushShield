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

	"github.com/pushshield/pushshield/internal/hook"
	"github.com/pushshield/pushshield/internal/report"
	"github.com/pushshield/pushshield/internal/version"
)

func (a *App) newHookManager(ctx context.Context) (*hook.Manager, error) {
	runner, repo, exitErr := a.openRepo(ctx)
	if exitErr != nil {
		return nil, exitErr
	}
	engine, err := os.Executable()
	if err != nil {
		return nil, &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: "cannot resolve the engine path"}
	}
	engine, err = filepath.Abs(engine)
	if err != nil {
		return nil, &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: "cannot resolve the engine path"}
	}
	return &hook.Manager{Runner: runner, RepoRoot: repo.Root, GitDir: repo.GitDir, EnginePath: engine}, nil
}

func (a *App) cmdInstallHook(ctx context.Context, g Globals, args []string) error {
	start := time.Now()
	fs := flag.NewFlagSet("install-hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	force := fs.Bool("force", false, "")
	hooksDir := fs.String("hook-path", "", "")
	engine := fs.String("engine", "", "")
	if err := fs.Parse(args); err != nil {
		return ErrUsage("%v", err)
	}
	if fs.NArg() > 0 {
		return ErrUsage("unexpected argument %q", fs.Arg(0))
	}
	mgr, err := a.newHookManager(ctx)
	if err != nil {
		return err
	}
	if *engine != "" {
		abs, err := filepath.Abs(*engine)
		if err != nil {
			return ErrUsage("invalid --engine path")
		}
		mgr.EnginePath = abs
	}
	res, err := mgr.Install(ctx, *force, *hooksDir)
	if err != nil {
		var conflict *hook.ErrConflict
		if errors.As(err, &conflict) {
			if conflict.Code == "E_HOOK_UNSAFE_PATH" {
				return ErrHookUnsafe(conflict.Message, conflict.Details)
			}
			return ErrHookConflict(conflict.Message, conflict.Details)
		}
		return &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: "hook install failed", Details: sanitize(err)}
	}
	return a.emitHook(g, report.CommandInstallHook, start, &res.Hook)
}

func (a *App) cmdUninstallHook(ctx context.Context, g Globals, args []string) error {
	start := time.Now()
	fs := flag.NewFlagSet("uninstall-hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return ErrUsage("%v", err)
	}
	if fs.NArg() > 0 {
		return ErrUsage("unexpected argument %q", fs.Arg(0))
	}
	mgr, err := a.newHookManager(ctx)
	if err != nil {
		return err
	}
	res, err := mgr.Uninstall(ctx)
	if err != nil {
		var conflict *hook.ErrConflict
		if errors.As(err, &conflict) {
			return ErrHookConflict(conflict.Message, conflict.Details)
		}
		return &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: "hook uninstall failed", Details: sanitize(err)}
	}
	return a.emitHook(g, report.CommandUninstallHook, start, &res.Hook)
}

func (a *App) cmdHook(ctx context.Context, g Globals, args []string) error {
	start := time.Now()
	if len(args) == 0 || args[0] != "status" {
		return ErrUsage("usage: pushshield hook status")
	}
	if len(args) > 1 {
		return ErrUsage("unexpected argument %q", args[1])
	}
	mgr, err := a.newHookManager(ctx)
	if err != nil {
		return err
	}
	obj, installed, err := mgr.Status(ctx)
	if err != nil {
		var conflict *hook.ErrConflict
		if errors.As(err, &conflict) {
			return ErrHookConflict(conflict.Message, conflict.Details)
		}
		return &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: "hook status failed", Details: sanitize(err)}
	}
	_ = installed
	return a.emitHook(g, report.CommandInstallHook, start, obj)
}

func (a *App) emitHook(g Globals, command string, start time.Time, obj *report.HookObject) error {
	env := report.NewEnvelope(command, version.Version)
	env.Result = report.ResultAllowed
	env.DurationMs = time.Since(start).Milliseconds()
	env.Hook = obj
	if g.JSON {
		a.writeJSON(env)
		return nil
	}
	fmt.Fprintf(a.Stdout, "hook: %s\n", obj.State)
	fmt.Fprintf(a.Stdout, "path: %s\n", obj.Path)
	fmt.Fprintf(a.Stdout, "managed: %t\n", obj.Managed)
	fmt.Fprintf(a.Stdout, "hooks path source: %s\n", obj.HooksPathSource)
	if obj.ChainedHook != nil {
		fmt.Fprintf(a.Stdout, "chained: %s\n", *obj.ChainedHook)
	}
	for _, w := range obj.Warnings {
		fmt.Fprintf(a.Stdout, "warning: %s\n", w)
	}
	return nil
}
