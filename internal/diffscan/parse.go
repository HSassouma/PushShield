// Package diffscan streams per-commit unified diffs and extracts exactly the
// added lines with file/line/column metadata, bounded by explicit limits.
package diffscan

import (
	"bufio"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Limits are the effective extraction caps.
type Limits struct {
	MaxCommits    int64
	MaxPatchBytes int64
	MaxFileBytes  int64
	MaxLineBytes  int64
}

// DefaultLimits mirrors the documented defaults.
func DefaultLimits() Limits {
	return Limits{
		MaxCommits:    500,
		MaxPatchBytes: 209715200,
		MaxFileBytes:  2097152,
		MaxLineBytes:  65536,
	}
}

// Line is one added line.
type Line struct {
	Commit string
	File   string
	Line   int
	Column int
	Text   string
}

// CommitStat is the per-commit telemetry emitted when a commit record ends.
type CommitStat struct {
	SHA          string
	Date         string
	FilesChanged int
	AddedLines   int
}

// Warning is a non-secret-bearing scan warning.
type Warning struct {
	Code    string
	Message string
	File    string
	Commit  string
}

// Stats is the aggregate extraction telemetry.
type Stats struct {
	Commits             int
	FilesInspected      int
	AddedLinesInspected int
	PatchBytes          int64
	Truncated           bool
	// Incomplete means detection could not cover the resolved range at all
	// (commit, patch or block-window limit).
	Incomplete bool
	// Unscanned means content was skipped by a size limit (oversized file or
	// line), so a secret may have been present but was never examined.
	Unscanned bool
	Warnings  []Warning
}

// Callbacks receives parser events.
type Callbacks struct {
	OnLine   func(Line)
	OnBlock  func([]Line) // contiguous added lines in one file, bounded
	OnCommit func(CommitStat)
}

// Parser parses `git log -p` output. It is not safe for concurrent use.
type Parser struct {
	Limits      Limits
	WindowLines int
	// WindowBytes bounds the multi-line window's total text size.
	WindowBytes int
	Callbacks   Callbacks

	stats Stats

	curCommit   string
	curDate     string
	curFile     string
	curFileHint string
	curLine     int
	inHunk      bool
	binary      bool
	fileBytes   int64
	commitFiles map[string]bool
	commitAdded int
	lineWarned  map[string]bool
	block       []Line
	blockBytes  int
}

// NewParser returns a parser with documented defaults.
func NewParser(cb Callbacks) *Parser {
	return &Parser{
		WindowLines: 40,
		WindowBytes: 8192,
		Callbacks:   cb,
		lineWarned:  map[string]bool{},
		commitFiles: map[string]bool{},
	}
}

// Stats returns the accumulated telemetry.
func (p *Parser) Stats() Stats { return p.stats }

// Parse consumes the stream. A nil error means the stream was parsed to the
// end within limits; io.EOF is normal.
func (p *Parser) Parse(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, truncatedLine, bytesRead, err := readLine(br, p.Limits.MaxLineBytes)
		p.stats.PatchBytes += int64(bytesRead)
		if p.Limits.MaxPatchBytes > 0 && p.stats.PatchBytes > p.Limits.MaxPatchBytes {
			p.stats.Truncated = true
			p.stats.Incomplete = true
			p.addWarning(Warning{Code: "patch-too-large",
				Message: fmt.Sprintf("patch exceeded maxPatchBytes=%d; scan is incomplete", p.Limits.MaxPatchBytes)})
			p.flushBlock()
			p.finishCommit()
			return nil
		}
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil && err != io.EOF {
			return err
		}
		p.handleLine(string(line), truncatedLine)
		if err == io.EOF {
			break
		}
	}
	p.flushBlock()
	p.finishCommit()
	return nil
}

// readLine reads one line, capping allocation at limit bytes and discarding
// the remainder of an oversized line.
func readLine(br *bufio.Reader, limit int64) (line []byte, truncated bool, n int64, err error) {
	if limit <= 0 {
		limit = 65536
	}
	var buf []byte
	for {
		chunk, e := br.ReadSlice('\n')
		n += int64(len(chunk))
		if int64(len(buf))+int64(len(chunk)) > limit && !truncated {
			// Keep at most the limit, then discard the rest of the line.
			remaining := limit - int64(len(buf))
			if remaining > 0 {
				buf = append(buf, chunk[:remaining]...)
			}
			truncated = true
			chunk = nil
		}
		if !truncated && len(chunk) > 0 {
			buf = append(buf, chunk...)
		}
		if e == bufio.ErrBufferFull {
			continue
		}
		if e != nil {
			// io.EOF with a trailing partial line is still data.
			out := trimEOL(buf)
			return out, truncated, n, e
		}
		out := trimEOL(buf)
		return out, truncated, n, nil
	}
}

func trimEOL(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	if len(b) > 0 && b[len(b)-1] == '\r' {
		b = b[:len(b)-1]
	}
	return b
}

func (p *Parser) handleLine(line string, truncated bool) {
	if strings.HasPrefix(line, "\x1e") {
		p.flushBlock()
		p.finishCommit()
		p.startCommit(line)
		return
	}

	if p.curCommit == "" {
		return // preamble before the first record
	}

	switch {
	case strings.HasPrefix(line, "diff --git "):
		p.flushBlock()
		p.curFile = ""
		p.curFileHint = diffGitPath(line)
		p.inHunk = false
		p.binary = false
		p.fileBytes = 0
	case strings.HasPrefix(line, "Binary files ") || strings.HasPrefix(line, "GIT binary patch"):
		p.flushBlock()
		p.binary = true
		p.curFile = ""
		// A binary credential container (PKCS#12, Java keystore, KeePass DB,
		// PGP keyring, provisioning profile) cannot be decoded here, but it
		// routinely contains private key material. Passing it silently would
		// make an incomplete scan allow the push, so mark it unscanned and let
		// policy (strictLargeFiles, on by default) fail closed.
		if isCredentialContainer(p.curFileHint) {
			p.stats.Truncated = true
			p.stats.Unscanned = true
			p.addWarning(Warning{Code: "binary-credential-container",
				Message: "A binary credential container was not scanned; remove it or allowlist its path.",
				File:    p.curFileHint, Commit: p.curCommit})
			return
		}
		p.addWarning(Warning{Code: "binary-skipped", Message: "Skipped binary file; not scanned.", Commit: p.curCommit})
	case strings.HasPrefix(line, "+++ "):
		raw := strings.TrimPrefix(line, "+++ ")
		if raw == "/dev/null" {
			p.curFile = ""
			return
		}
		name, ok := parsePath(raw)
		if !ok {
			p.curFile = ""
			p.addWarning(Warning{Code: "invalid-path", Message: "Skipped file with an unsafe or unparseable path.", Commit: p.curCommit})
			return
		}
		p.curFile = name
		p.fileBytes = 0
		p.commitFiles[name] = true
	case strings.HasPrefix(line, "@@ "):
		n, ok := parseHunkNewStart(line)
		if !ok {
			p.inHunk = false
			return
		}
		p.inHunk = true
		p.curLine = n
	case p.inHunk && strings.HasPrefix(line, "+"):
		if p.curFile == "" || p.binary {
			return
		}
		text := line[1:]
		if truncated {
			p.stats.Truncated = true
			p.stats.Unscanned = true
			if !p.lineWarned[p.curFile] {
				p.lineWarned[p.curFile] = true
				p.addWarning(Warning{Code: "line-too-long",
					Message: fmt.Sprintf("A line exceeded maxLineBytes=%d and was truncated.", p.Limits.MaxLineBytes),
					File:    p.curFile, Commit: p.curCommit})
			}
		}
		p.fileBytes += int64(len(text))
		if p.Limits.MaxFileBytes > 0 && p.fileBytes > p.Limits.MaxFileBytes {
			p.stats.Truncated = true
			p.stats.Unscanned = true
			if !p.lineWarned["size:"+p.curFile] {
				p.lineWarned["size:"+p.curFile] = true
				p.addWarning(Warning{Code: "file-too-large",
					Message: fmt.Sprintf("A file exceeded maxFileBytes=%d; remaining added lines were skipped.", p.Limits.MaxFileBytes),
					File:    p.curFile, Commit: p.curCommit})
			}
			return
		}
		l := Line{Commit: p.curCommit, File: p.curFile, Line: p.curLine, Column: 1, Text: text}
		if p.Callbacks.OnLine != nil {
			p.Callbacks.OnLine(l)
		}
		p.appendBlock(l)
		p.curLine++
		p.commitAdded++
		p.stats.AddedLinesInspected++
	case p.inHunk && strings.HasPrefix(line, "-"):
		// deleted line: ignored (Q20)
		p.flushBlock()
	case p.inHunk && strings.HasPrefix(line, " "):
		p.flushBlock()
		p.curLine++
	case p.inHunk && strings.HasPrefix(line, `\`):
		// "\ No newline at end of file"
	case strings.HasPrefix(line, "rename from"), strings.HasPrefix(line, "rename to"),
		strings.HasPrefix(line, "similarity index"), strings.HasPrefix(line, "index "),
		strings.HasPrefix(line, "new file mode"), strings.HasPrefix(line, "deleted file mode"),
		strings.HasPrefix(line, "old mode"), strings.HasPrefix(line, "new mode"),
		strings.HasPrefix(line, "--- "), strings.HasPrefix(line, "---"):
		// metadata: no added content
	default:
		// Unknown line inside a hunk is treated as non-content.
		if p.inHunk {
			p.flushBlock()
		}
	}
}

func (p *Parser) startCommit(header string) {
	rest := strings.TrimPrefix(header, "\x1e")
	parts := strings.SplitN(rest, "\x1f", 2)
	p.curCommit = strings.TrimSpace(parts[0])
	p.curDate = ""
	if len(parts) == 2 {
		secs, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		if err == nil {
			p.curDate = formatUTC(secs)
		}
	}
	p.curFile = ""
	p.curFileHint = ""
	p.inHunk = false
	p.binary = false
	p.fileBytes = 0
	p.commitFiles = map[string]bool{}
	p.commitAdded = 0
	p.stats.Commits++
	if p.Limits.MaxCommits > 0 && int64(p.stats.Commits) > p.Limits.MaxCommits {
		p.stats.Truncated = true
		p.stats.Incomplete = true
		p.addWarning(Warning{Code: "commit-limit",
			Message: fmt.Sprintf("Commit count exceeded maxCommits=%d; scan is incomplete.", p.Limits.MaxCommits)})
	}
}

func (p *Parser) finishCommit() {
	if p.curCommit == "" {
		return
	}
	if p.Callbacks.OnCommit != nil {
		p.Callbacks.OnCommit(CommitStat{
			SHA:          p.curCommit,
			Date:         p.curDate,
			FilesChanged: len(p.commitFiles),
			AddedLines:   p.commitAdded,
		})
	}
	p.stats.FilesInspected += len(p.commitFiles)
	p.curCommit = ""
}

func (p *Parser) appendBlock(l Line) {
	lineLimit := p.WindowLines
	if lineLimit <= 0 {
		lineLimit = 1
	}
	byteLimit := p.WindowBytes
	if byteLimit <= 0 {
		byteLimit = 1
	}
	if len(l.Text) > byteLimit {
		p.flushBlock()
		p.stats.Truncated = true
		p.stats.Incomplete = true
		p.addWarning(Warning{Code: "block-window-too-large",
			Message: fmt.Sprintf("an added line exceeded maxBlockWindowBytes=%d; multi-line scanning is incomplete", byteLimit),
			File:    l.File, Commit: l.Commit})
		return
	}
	if len(p.block) >= lineLimit || p.blockBytes+len(l.Text) > byteLimit {
		p.flushBlock()
	}
	p.block = append(p.block, l)
	p.blockBytes += len(l.Text)
	if len(p.block) >= lineLimit || p.blockBytes >= byteLimit {
		p.flushBlock()
	}
}
func (p *Parser) flushBlock() {
	if len(p.block) == 0 {
		return
	}
	if p.Callbacks.OnBlock != nil {
		p.Callbacks.OnBlock(p.block)
	}
	p.block = nil
	p.blockBytes = 0
}

func (p *Parser) addWarning(w Warning) {
	p.stats.Warnings = append(p.stats.Warnings, w)
}

func formatUTC(secs int64) string {
	return time.Unix(secs, 0).UTC().Format(time.RFC3339)
}

// parseHunkNewStart extracts the post-image start line of a hunk header:
// "@@ -a,b +c,d @@" or "@@ -a +c @@".
func parseHunkNewStart(header string) (int, bool) {
	plus := strings.Index(header, " +")
	if plus < 0 {
		return 0, false
	}
	rest := header[plus+2:]
	end := strings.IndexAny(rest, " ,@")
	if end >= 0 {
		rest = rest[:end]
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// diffGitPath extracts the post-image path from a `diff --git a/x b/y` line.
// Binary diffs omit the `+++` header, so this is the only path available for
// deciding whether an unreadable file is a credential container.
func diffGitPath(line string) string {
	rest := strings.TrimPrefix(line, "diff --git ")
	if i := strings.LastIndex(rest, ` "b/`); i >= 0 && strings.HasSuffix(rest, `"`) {
		if p, ok := parsePath(rest[i+1:]); ok {
			return p
		}
	}
	if i := strings.LastIndex(rest, " b/"); i >= 0 {
		if p, ok := parsePath(rest[i+1:]); ok {
			return p
		}
	}
	return ""
}

// credentialContainers are binary formats whose purpose is to hold key
// material. Their content cannot be scanned as text, so a push that adds one
// must be treated as unscanned rather than silently allowed.
var credentialContainers = map[string]bool{
	".p12": true, ".pfx": true, ".jks": true, ".keystore": true,
	".jceks": true, ".truststore": true, ".kdbx": true, ".ppk": true,
	".gpg": true, ".pgp": true, ".mobileprovision": true, ".der": true,
	".p7b": true, ".p7c": true, ".p8": true, ".kdb": true,
}

func isCredentialContainer(path string) bool {
	if path == "" {
		return false
	}
	return credentialContainers[strings.ToLower(filepath.Ext(path))]
}

// parsePath turns a "+++ b/path" operand into a validated repo-relative path.
func parsePath(raw string) (string, bool) {
	if strings.HasPrefix(raw, `"`) {
		unq, ok := unquoteC(raw)
		if !ok {
			return "", false
		}
		raw = unq
	}
	raw = strings.TrimPrefix(raw, "b/")
	if raw == "" || raw == "/dev/null" {
		return "", false
	}
	return ValidatePath(raw)
}

// ValidatePath rejects unsafe repository paths. It returns the cleaned,
// slash-separated, repo-relative path.
func ValidatePath(p string) (string, bool) {
	if p == "" || len(p) > 4096 {
		return "", false
	}
	if strings.ContainsRune(p, 0) {
		return "", false
	}
	if strings.Contains(p, `\`) {
		// Git uses '/'; a backslash is either a Windows separator or a
		// suspicious filename. Reject both.
		return "", false
	}
	if strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
		return "", false
	}
	// Reject drive-letter and UNC-ish forms outright.
	if len(p) > 1 && p[1] == ':' {
		return "", false
	}
	clean := path.Clean(p)
	if clean == "." || clean == "" || strings.HasPrefix(clean, "../") || clean == ".." {
		return "", false
	}
	return clean, true
}

// unquoteC decodes Git's C-style quoted path.
func unquoteC(s string) (string, bool) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	body := s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(body) {
			return "", false
		}
		switch body[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '"', '\\':
			b.WriteByte(body[i])
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'f':
			b.WriteByte(12)
		case 'v':
			b.WriteByte(11)
		default:
			if body[i] >= '0' && body[i] <= '7' && i+2 < len(body) {
				v, err := strconv.ParseUint(body[i:i+3], 8, 8)
				if err != nil {
					return "", false
				}
				b.WriteByte(byte(v))
				i += 2
			} else {
				return "", false
			}
		}
	}
	return b.String(), true
}
