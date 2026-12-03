// Command fakeengine is a test double for the PushShield engine. It is only
// used by the security suite to prove that the generated hook fails closed on
// engine crashes, unexpected exit codes, and missing engines.
package main

import (
	"io"
	"os"
	"strconv"
)

func main() {
	// Drain hook stdin so the parent never blocks on a full pipe.
	_, _ = io.Copy(io.Discard, os.Stdin)
	if marker := os.Getenv("FAKE_ENGINE_MARKER"); marker != "" {
		_ = os.WriteFile(marker, []byte("ran"), 0o644)
	}
	code := 0
	if raw := os.Getenv("FAKE_ENGINE_EXIT"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			code = n
		}
	}
	os.Exit(code)
}
