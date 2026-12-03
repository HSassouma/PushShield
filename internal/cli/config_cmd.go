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

	"github.com/pushshield/pushshield/internal/config"
	"github.com/pushshield/pushshield/internal/gitx"
	"github.com/pushshield/pushshield/internal/report"
	"github.com/pushshield/pushshield/internal/version"
)

func (a *App) cmdConfig(ctx context.Context, g Globals, args []string) error {
	start := time.Now()
	if len(args) == 0 {
		return ErrUsage("usage: pushshield config get|set|list")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "get":
		if len(rest) != 1 {
			return ErrUsage("usage: pushshield config get <key>")
		}
		eff, err := a.effectiveConfig(ctx, "")
		if err != nil {
			return err
		}
		val, ok := eff.EffectiveValue(rest[0])
		if !ok {
			return ErrConfig(&config.Error{Path: rest[0], Message: "unknown configuration key"})
		}
		return a.emitConfig(g, start, "", map[string]string{rest[0]: val})
	case "list":
		if len(rest) != 0 {
			return ErrUsage("usage: pushshield config list")
		}
		eff, err := a.effectiveConfig(ctx, "")
		if err != nil {
			return err
		}
		values := map[string]string{}
		for _, k := range config.Keys() {
			if v, ok := eff.EffectiveValue(k); ok {
				values[k] = v
			}
		}
		return a.emitConfig(g, start, "", values)
	case "set":
		fs := flag.NewFlagSet("config set", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		repoLayer := fs.Bool("repo", false, "")
		if err := fs.Parse(rest); err != nil {
			return ErrUsage("%v", err)
		}
		if fs.NArg() != 2 {
			return ErrUsage("usage: pushshield config set <key> <value> [--repo]")
		}
		key, value := fs.Arg(0), fs.Arg(1)
		path, err := a.configWritePath(ctx, *repoLayer)
		if err != nil {
			return err
		}
		if err := config.Set(path, key, value); err != nil {
			var ce *config.Error
			if errors.As(err, &ce) {
				return ErrConfig(ce)
			}
			return ErrConfig(err)
		}
		return a.emitConfig(g, start, path, map[string]string{key: value})
	default:
		return ErrUsage("unknown config command %q", sub)
	}
}

func (a *App) configWritePath(ctx context.Context, repoLayer bool) (string, error) {
	if repoLayer {
		_, repo, exitErr := a.openRepo(ctx)
		if exitErr != nil {
			return "", exitErr
		}
		return filepath.Join(repo.Root, ".pushshield.json"), nil
	}
	p, err := config.UserConfigPath()
	if err != nil {
		return "", &ExitError{Code: "E_CONFIG_INVALID", Exit: ExitConfig, Message: err.Error()}
	}
	return p, nil
}

// effectiveConfig loads configuration, tolerating a non-repository directory.
func (a *App) effectiveConfig(ctx context.Context, repoRoot string) (*config.Effective, error) {
	dir := a.WorkDir
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, &ExitError{Code: "E_INTERNAL", Exit: ExitInternal, Message: "cannot determine working directory"}
		}
		dir = wd
	}
	root := repoRoot
	if root == "" {
		if runner, err := gitx.New(dir); err == nil {
			if repo, err := gitx.Discover(ctx, runner); err == nil {
				root = repo.Root
			}
		}
	}
	cfg, err := config.Load(root)
	if err != nil {
		return nil, ErrConfig(err)
	}
	return cfg, nil
}

func (a *App) emitConfig(g Globals, start time.Time, path string, values map[string]string) error {
	env := report.NewEnvelope(report.CommandConfig, version.Version)
	env.Result = report.ResultAllowed
	env.DurationMs = time.Since(start).Milliseconds()
	if path != "" {
		env.Config = &report.ConfigObject{Path: path, Values: values}
	} else {
		env.Config = &report.ConfigObject{Values: values}
	}
	if g.JSON {
		a.writeJSON(env)
		return nil
	}
	if path != "" {
		fmt.Fprintf(a.Stdout, "wrote %s\n", path)
	}
	for _, k := range config.Keys() {
		if v, ok := values[k]; ok {
			fmt.Fprintf(a.Stdout, "%s = %s\n", k, v)
		}
	}
	return nil
}
