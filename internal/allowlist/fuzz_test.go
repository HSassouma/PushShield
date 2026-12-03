package allowlist

import "testing"

// FuzzParseIgnore checks that arbitrary ignore-file bytes are either rejected as
// a whole file or produce only well-formed entries.
func FuzzParseIgnore(f *testing.F) {
	seeds := []string{
		"",
		"# comment\n",
		"path:docs/**\nrule:jwt\nvalue:abc\n",
		"path:../escape\n",
		"path:/absolute\n",
		"value:has:colons\n",
		"unknown:kind\n",
		"path:" + string(make([]byte, 4097)) + "\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, warnings, err := ParseIgnore(data)
		if err != nil {
			return
		}
		for _, e := range entries {
			switch e.Kind {
			case "path", "rule", "value":
			default:
				t.Fatalf("unknown entry kind %q", e.Kind)
			}
			if e.Value == "" {
				t.Fatalf("empty value accepted: %+v", e)
			}
		}
		_ = warnings
	})
}
