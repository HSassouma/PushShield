package pushscope

import (
	"strings"
	"testing"
)

// FuzzParseStdin checks that hook stdin is either rejected cleanly or parsed
// into structurally valid updates; it must never panic.
func FuzzParseStdin(f *testing.F) {
	zero := strings.Repeat("0", 40)
	seeds := []string{
		"",
		"refs/heads/main " + strings.Repeat("a", 40) + " refs/heads/main " + zero + "\n",
		"(delete) " + zero + " refs/heads/main " + strings.Repeat("b", 40) + "\n",
		"refs/tags/v1 " + strings.Repeat("c", 64) + " refs/tags/v1 " + strings.Repeat("0", 64) + "\r\n",
		"bad line\n",
		"refs/heads/main zzz refs/heads/main " + zero + "\n",
		"refs/heads/a\\b " + strings.Repeat("a", 40) + " refs/heads/x " + zero + "\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		updates, err := ParseStdin(strings.NewReader(string(data)))
		if err != nil {
			return
		}
		for _, u := range updates {
			if !validRef(u.LocalRef) || !validRef(u.RemoteRef) {
				t.Fatalf("invalid ref accepted: %+v", u)
			}
			if !validOID(u.LocalOID) || !validOID(u.RemoteOID) {
				t.Fatalf("invalid OID accepted: %+v", u)
			}
			switch u.Type {
			case TypeCreate, TypeUpdate, TypeDelete:
			default:
				t.Fatalf("unknown update type: %+v", u)
			}
		}
	})
}
