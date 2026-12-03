// Package logging provides a stderr-only leveled logger whose API cannot accept
// a raw match value: fields are constructed from typed helpers that only carry
// rule IDs, paths, counts and durations.
package logging

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Level is a log verbosity level.
type Level int

const (
	LevelError Level = iota
	LevelWarn
	LevelInfo
	LevelDebug
)

// Field is a structured, sanitized log field. The unexported constructor set
// below is the only way to build one outside this package.
type Field struct {
	key   string
	value string
}

// Rule identifies a detection rule by ID only.
func Rule(id string) Field { return Field{key: "rule", value: sanitize(id)} }

// Path identifies a repository-relative path.
func Path(p string) Field { return Field{key: "path", value: sanitize(p)} }

// Count reports a numeric counter.
func Count(n int) Field { return Field{key: "count", value: fmt.Sprintf("%d", n)} }

// Dur reports a duration.
func Dur(d time.Duration) Field { return Field{key: "dur", value: d.String()} }

// Str attaches a short, non-secret label (command name, mode, error class).
func Str(key, value string) Field {
	return Field{key: sanitize(key), value: sanitize(value)}
}

func sanitize(s string) string {
	// Strip control characters so a crafted path cannot forge log lines.
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			// drop
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Logger writes leveled lines to a single writer (stderr).
type Logger struct {
	mu    sync.Mutex
	out   io.Writer
	level Level
}

// New returns a logger writing to w at the given level.
func New(w io.Writer, level Level) *Logger {
	if w == nil {
		w = os.Stderr
	}
	return &Logger{out: w, level: level}
}

// Discard returns a logger that writes nothing.
func Discard() *Logger { return New(io.Discard, LevelError) }

// Level returns the current level.
func (l *Logger) Level() Level { return l.level }

// SetLevel changes the verbosity.
func (l *Logger) SetLevel(level Level) { l.level = level }

func (l *Logger) log(level Level, name, msg string, fields []Field) {
	if level > l.level {
		return
	}
	var b strings.Builder
	b.WriteString("pushshield ")
	b.WriteString(name)
	b.WriteString(": ")
	b.WriteString(sanitize(msg))
	for _, f := range fields {
		b.WriteByte(' ')
		b.WriteString(f.key)
		b.WriteByte('=')
		b.WriteString(f.value)
	}
	b.WriteByte('\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.out, b.String())
}

// Error logs at error level.
func (l *Logger) Error(msg string, fields ...Field) { l.log(LevelError, "error", msg, fields) }

// Warn logs at warn level.
func (l *Logger) Warn(msg string, fields ...Field) { l.log(LevelWarn, "warn", msg, fields) }

// Info logs at info level.
func (l *Logger) Info(msg string, fields ...Field) { l.log(LevelInfo, "info", msg, fields) }

// Debug logs at debug level.
func (l *Logger) Debug(msg string, fields ...Field) { l.log(LevelDebug, "debug", msg, fields) }
