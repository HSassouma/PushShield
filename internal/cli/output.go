package cli

import (
	"fmt"
	"strings"

	"github.com/pushshield/pushshield/internal/report"
)

const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
	ansiDim    = "\x1b[2m"
	ansiBold   = "\x1b[1m"
)

type painter struct {
	enabled bool
}

func (p painter) paint(code, s string) string {
	if !p.enabled {
		return s
	}
	return code + s + ansiReset
}

func severityColor(sev string) string {
	switch sev {
	case "critical", "high":
		return ansiRed
	case "medium":
		return ansiYellow
	default:
		return ansiCyan
	}
}

// renderScan writes the human-readable report to stdout.
func (a *App) renderScan(env *report.Envelope, g Globals) {
	p := painter{enabled: a.useColor(g)}
	if env.Policy != nil && env.Policy.Blocked {
		reason := ""
		if env.Policy.BlockReason != nil {
			reason = " — " + *env.Policy.BlockReason
		}
		fmt.Fprintf(a.Stdout, "%s%s\n", p.paint(ansiRed+ansiBold, "PushShield: PUSH BLOCKED"), reason)
	} else {
		fmt.Fprintln(a.Stdout, p.paint(ansiBold, "PushShield: allowed"))
	}

	if env.Scan != nil {
		status := ""
		if env.Scan.Incomplete {
			status = ", scan incomplete"
		}
		if env.Scan.UnscannedContent {
			status += ", oversized content skipped"
		}
		fmt.Fprintf(a.Stdout, "%s\n", p.paint(ansiDim, fmt.Sprintf(
			"scanned %d commit(s), %d file(s), %d added line(s) in %dms%s",
			env.Scan.CommitsScanned, env.Scan.FilesInspected, env.Scan.AddedLinesInspected, env.DurationMs, status)))
	}

	if env.Summary != nil && env.Summary.Total > 0 {
		fmt.Fprintln(a.Stdout)
		current := ""
		for _, f := range env.Findings {
			if f.Suppressed {
				continue
			}
			if f.Severity != current {
				current = f.Severity
				fmt.Fprintln(a.Stdout, p.paint(severityColor(f.Severity)+ansiBold, strings.ToUpper(f.Severity)))
			}
			fmt.Fprintf(a.Stdout, "  %s:%d:%d  %s  %s\n",
				f.File, f.Line, f.Column,
				p.paint(ansiBold, f.RuleID),
				p.paint(ansiDim, "confidence "+f.Confidence))
			fmt.Fprintf(a.Stdout, "    %s\n", f.Description)
			if f.MaskedPreview != nil {
				fmt.Fprintf(a.Stdout, "    matched: %s\n", *f.MaskedPreview)
			}
			fmt.Fprintf(a.Stdout, "    fix: %s\n", f.Remediation)
			fmt.Fprintf(a.Stdout, "    commit: %s\n", shortSHA(f.Commit))
		}
	}

	suppressedShown := false
	for _, f := range env.Findings {
		if !f.Suppressed {
			continue
		}
		if !suppressedShown {
			suppressedShown = true
			fmt.Fprintln(a.Stdout)
			fmt.Fprintln(a.Stdout, p.paint(ansiDim+ansiBold, "Suppressed"))
		}
		why := ""
		if f.SuppressionReason != nil {
			why = " — " + *f.SuppressionReason
		}
		fmt.Fprintf(a.Stdout, "  %s:%d  %s%s\n", f.File, f.Line, f.RuleID, p.paint(ansiDim, why))
	}

	if env.Summary != nil && env.Summary.Total == 0 {
		fmt.Fprintln(a.Stdout, "No secrets detected in the outgoing commits.")
	}

	if len(env.Warnings) > 0 {
		fmt.Fprintln(a.Stdout)
		fmt.Fprintln(a.Stdout, p.paint(ansiDim+ansiBold, "Warnings"))
		for _, w := range env.Warnings {
			loc := ""
			if w.File != nil {
				loc = " (" + *w.File + ")"
			}
			fmt.Fprintf(a.Stdout, "  %s: %s%s\n", w.Code, w.Message, loc)
		}
	}

	if env.Policy != nil {
		fmt.Fprintln(a.Stdout)
		fmt.Fprintf(a.Stdout, "%s\n", p.paint(ansiDim, fmt.Sprintf(
			"policy: block %s at confidence >= %s, fail-closed=%t, sources: %s",
			strings.Join(env.Policy.BlockSeverities, ","), env.Policy.MinConfidence,
			env.Policy.FailClosed, strings.Join(env.Policy.ConfigSources, ", "))))
		if len(env.Policy.Relaxations) > 0 {
			for _, r := range env.Policy.Relaxations {
				fmt.Fprintf(a.Stdout, "  relaxation (%s): %s\n", r.Source, r.Key)
			}
		}
	}

	if env.Policy != nil && env.Policy.Blocked {
		fmt.Fprintln(a.Stdout)
		fmt.Fprintln(a.Stdout, p.paint(ansiDim, "Rotate any real credential, remove it from the commit, and rewrite history before pushing."))
		fmt.Fprintln(a.Stdout, p.paint(ansiDim, "To bypass (not recommended): git push --no-verify"))
	}
}
