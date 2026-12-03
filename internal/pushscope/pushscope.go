// Package pushscope resolves exactly which commits are being pushed, from the
// pre-push hook's stdin or from CLI context.
package pushscope

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/pushshield/pushshield/internal/gitx"
)

// Ref change types, matching the JSON contract.
const (
	TypeCreate  = "create"
	TypeUpdate  = "update"
	TypeDelete  = "delete"
	TypeUnknown = "unknown"
)

// Strategy values.
const (
	StrategyRange   = "range"
	StrategyUnreach = "unreachable-from-remote"
	StrategyMixed   = "mixed"
)

// MaxRemoteNameLen bounds the remote name accepted from hook arguments.
const MaxRemoteNameLen = 200

// deleteLocalRef is the literal local ref Git sends for a ref deletion.
const deleteLocalRef = "(delete)"

// Update is one ref update line from Git.
type Update struct {
	LocalRef  string
	LocalOID  string
	RemoteRef string
	RemoteOID string
	Type      string
	Commits   []string
}

// MalformedError reports a hook stdin line that does not match githooks(5).
type MalformedError struct {
	Line int
	Text string
}

func (e *MalformedError) Error() string {
	return fmt.Sprintf("malformed hook input on line %d: expected '<local ref> <local oid> <remote ref> <remote oid>'", e.Line)
}

// Scope is the resolved set of refs and commits for one push.
type Scope struct {
	Updates    []Update
	Commits    []string
	Strategy   string
	Truncated  bool
	Incomplete bool
	Warnings   []string
	MaxCommits int64
}

// ParseStdin parses Git's pre-push input. Empty input yields no updates.
func ParseStdin(r io.Reader) ([]Update, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	line := 0
	var updates []Update
	for sc.Scan() {
		line++
		text := strings.TrimSuffix(sc.Text(), "\r")
		if strings.TrimSpace(text) == "" {
			continue
		}
		fields := strings.Split(text, " ")
		if len(fields) != 4 {
			return nil, &MalformedError{Line: line, Text: truncate(text)}
		}
		localRef, localOID, remoteRef, remoteOID := fields[0], fields[1], fields[2], fields[3]
		if !validRef(remoteRef) || !validOID(localOID) || !validOID(remoteOID) {
			return nil, &MalformedError{Line: line, Text: truncate(text)}
		}
		// Git sends "(delete)" as the local ref for a ref deletion (githooks(5)).
		// Normalize it to the remote ref so the report names the ref that is
		// actually being deleted, and require the zero local OID.
		if localRef == deleteLocalRef {
			if !gitx.IsZeroOID(localOID) {
				return nil, &MalformedError{Line: line, Text: truncate(text)}
			}
			updates = append(updates, Update{
				LocalRef: remoteRef, LocalOID: localOID,
				RemoteRef: remoteRef, RemoteOID: remoteOID,
				Type: TypeDelete,
			})
			continue
		}
		if !validRef(localRef) {
			return nil, &MalformedError{Line: line, Text: truncate(text)}
		}
		u := Update{LocalRef: localRef, LocalOID: localOID, RemoteRef: remoteRef, RemoteOID: remoteOID}
		switch {
		case gitx.IsZeroOID(localOID):
			u.Type = TypeDelete
		case gitx.IsZeroOID(remoteOID):
			u.Type = TypeCreate
		default:
			u.Type = TypeUpdate
		}
		updates = append(updates, u)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return updates, nil
}

func truncate(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}

func validOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// validRef accepts a full ref name without control characters or spaces.
func validRef(s string) bool {
	if s == "" || len(s) > 1024 || !strings.HasPrefix(s, "refs/") {
		return false
	}
	for _, c := range s {
		if c <= 0x20 || c == 0x7f || c == '\\' || c == '~' || c == '^' || c == ':' || c == '?' || c == '*' || c == '[' {
			return false
		}
	}
	return true
}

// ValidRemoteName bounds the remote name taken from hook arguments.
func ValidRemoteName(name string) bool {
	if name == "" || len(name) > MaxRemoteNameLen {
		return false
	}
	for _, c := range name {
		if c <= 0x20 || c == 0x7f || c == ';' || c == '|' || c == '&' || c == '$' || c == '`' || c == '\\' || c == '\'' || c == '"' {
			return false
		}
	}
	return true
}

// Resolver resolves commit sets against one repository.
type Resolver struct {
	Runner *gitx.Runner
	Remote string
	// MaxCommits caps the resolved set (0 = no cap).
	MaxCommits int64
}

// Resolve expands each update into the commits it introduces.
func (rs *Resolver) Resolve(ctx context.Context, updates []Update) (*Scope, error) {
	scope := &Scope{Updates: make([]Update, 0, len(updates)), MaxCommits: rs.MaxCommits}
	remote := rs.Remote
	if remote == "" {
		remote = "origin"
	}
	if !ValidRemoteName(remote) {
		return nil, fmt.Errorf("invalid remote name %q", remote)
	}
	seen := map[string]bool{}
	var order []string
	hasCreate, hasUpdate := false, false

	for _, u := range updates {
		out := u
		out.Commits = nil
		if u.Type != TypeDelete {
			commits, err := rs.commitsFor(ctx, u, remote, &hasCreate, &hasUpdate)
			if err != nil {
				return nil, err
			}
			out.Commits = commits
			for _, c := range commits {
				if !seen[c] {
					seen[c] = true
					order = append(order, c)
				}
			}
		}
		scope.Updates = append(scope.Updates, out)
	}

	switch {
	case hasCreate && hasUpdate:
		scope.Strategy = StrategyMixed
	case hasCreate:
		scope.Strategy = StrategyUnreach
	case hasUpdate:
		scope.Strategy = StrategyRange
	default:
		scope.Strategy = StrategyRange
	}

	if rs.MaxCommits > 0 && int64(len(order)) > rs.MaxCommits {
		scope.Truncated = true
		scope.Incomplete = true
		scope.Warnings = append(scope.Warnings, fmt.Sprintf(
			"resolved %d commits, exceeding maxCommits=%d; scan is incomplete", len(order), rs.MaxCommits))
		order = order[:rs.MaxCommits]
	}
	scope.Commits = order

	// Verify every resolved OID exists and is a commit. Batch the check so a
	// large push does not spawn one Git process per commit.
	if !rs.verifyCommits(ctx, order) {
		scope.Incomplete = true
		scope.Warnings = append(scope.Warnings, "a resolved commit object is missing or unreadable; scan is incomplete")
	}
	return scope, nil
}

// verifyCommits checks OIDs with git cat-file --batch-check, one process per
// bounded chunk. It returns false if any object is missing or is not a commit.
func (rs *Resolver) verifyCommits(ctx context.Context, oids []string) bool {
	const chunkSize = 1000
	for start := 0; start < len(oids); start += chunkSize {
		end := start + chunkSize
		if end > len(oids) {
			end = len(oids)
		}
		chunk := oids[start:end]
		input := []byte(strings.Join(chunk, "\n") + "\n")
		out, err := rs.Runner.RunInput(ctx, input, "cat-file", "--batch-check")
		if err != nil {
			return false
		}
		lines := nonEmptyLines(out)
		if len(lines) != len(chunk) {
			return false
		}
		for i, line := range lines {
			fields := strings.Fields(line)
			if len(fields) < 2 || fields[0] != chunk[i] || fields[1] != "commit" {
				return false
			}
		}
	}
	return true
}

func (rs *Resolver) commitsFor(ctx context.Context, u Update, remote string, hasCreate, hasUpdate *bool) ([]string, error) {
	isTag := strings.HasPrefix(u.LocalRef, "refs/tags/")
	isBranch := strings.HasPrefix(u.LocalRef, "refs/heads/")

	switch {
	case u.Type == TypeUpdate && isBranch:
		*hasUpdate = true
		// If the remote object is unknown locally (stale tracking ref), fall
		// back to the conservative unreachable-from-remote rule.
		if _, err := rs.Runner.RunString(ctx, "cat-file", "-e", u.RemoteOID+"^{commit}"); err != nil {
			*hasCreate = true
			return rs.revListNotRemote(ctx, u.LocalOID, remote)
		}
		out, err := rs.Runner.Run(ctx, "rev-list", u.RemoteOID+".."+u.LocalOID)
		if err != nil {
			return nil, err
		}
		return nonEmptyLines(out), nil
	case u.Type == TypeCreate || isTag:
		*hasCreate = true
		peeled, err := rs.peel(ctx, u.LocalOID)
		if err != nil {
			return nil, err
		}
		return rs.revListNotRemote(ctx, peeled, remote)
	default:
		// Unknown ref namespace with a nonzero remote side: be conservative.
		*hasCreate = true
		return rs.revListNotRemote(ctx, u.LocalOID, remote)
	}
}

func (rs *Resolver) peel(ctx context.Context, oid string) (string, error) {
	out, err := rs.Runner.RunString(ctx, "rev-parse", "--verify", oid+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve %s to a commit: %w", short(oid), err)
	}
	return out, nil
}

func (rs *Resolver) revListNotRemote(ctx context.Context, oid, remote string) ([]string, error) {
	out, err := rs.Runner.Run(ctx, "rev-list", oid, "--not", "--remotes="+remote)
	if err != nil {
		return nil, err
	}
	return nonEmptyLines(out), nil
}

func nonEmptyLines(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func short(oid string) string {
	if len(oid) > 7 {
		return oid[:7]
	}
	return oid
}

// ErrNoUpstream is returned when CLI scope cannot be derived.
var ErrNoUpstream = errors.New("current branch has no upstream; pass --from/--to or push from a tracked branch")

// FromCLI derives the scope for a plain `pushshield scan` invocation.
func FromCLI(ctx context.Context, runner *gitx.Runner, from, to string, maxCommits int64) (*Scope, error) {
	if to == "" {
		to = "HEAD"
	}
	if from == "" {
		up, err := runner.RunString(ctx, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}")
		if err != nil {
			return nil, ErrNoUpstream
		}
		from = strings.TrimSpace(up)
		if from == "" {
			return nil, ErrNoUpstream
		}
	}
	out, err := runner.Run(ctx, "rev-list", from+".."+to)
	if err != nil {
		return nil, err
	}
	commits := nonEmptyLines(out)
	scope := &Scope{Commits: commits, Strategy: StrategyRange, MaxCommits: maxCommits}
	if maxCommits > 0 && int64(len(commits)) > maxCommits {
		scope.Truncated = true
		scope.Incomplete = true
		scope.Warnings = append(scope.Warnings, "commit count exceeds maxCommits; scan is incomplete")
		scope.Commits = commits[:maxCommits]
	}
	localOID, _ := runner.RunString(ctx, "rev-parse", to)
	remoteOID, _ := runner.RunString(ctx, "rev-parse", from)
	name, _ := runner.RunString(ctx, "symbolic-ref", "--short", "HEAD")
	ref := "refs/heads/" + name
	if strings.HasPrefix(to, "refs/") {
		ref = to
	}
	scope.Updates = []Update{{
		LocalRef:  ref,
		LocalOID:  strings.TrimSpace(localOID),
		RemoteRef: ref,
		RemoteOID: strings.TrimSpace(remoteOID),
		Type:      TypeUpdate,
		Commits:   scope.Commits,
	}}
	return scope, nil
}
