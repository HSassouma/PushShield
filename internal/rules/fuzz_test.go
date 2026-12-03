package rules

import "testing"

// FuzzMatchLine asserts the prefilter invariant on arbitrary input: the fast
// path may never change which matches are produced.
func FuzzMatchLine(f *testing.F) {
	seeds := []string{
		"",
		"AKIAQ7Z2M4X9B6N8V3KL",
		"token = ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
		"postgres://user:pass@host:5432/db",
		"-----BEGIN RSA PRIVATE KEY-----",
		"Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
		"sk_live_51H8xQ2eZvKYlo2C9mN4pR7sT",
		"https://hooks.slack.com/services/T02ABCDEF/B03GHIJKL/AbCdEfGhIjKlMnOpQrStUvWx",
		"/// <reference types=\"node\" />",
		"AIzaSyD9tSrke72PouQMnMXa7eZSW0jkFMBWYQZ",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	reg, err := Default()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, text string) {
		fast := reg.MatchLine(text)
		ref := reg.matchLine(text, false)
		if len(fast) != len(ref) {
			t.Fatalf("prefilter changed match count for %q: %d vs %d", text, len(fast), len(ref))
		}
		for i := range fast {
			if fast[i].Rule != ref[i].Rule || fast[i].Start != ref[i].Start ||
				fast[i].End != ref[i].End || fast[i].Value != ref[i].Value {
				t.Fatalf("prefilter changed match %d for %q: %+v vs %+v", i, text, fast[i], ref[i])
			}
		}
	})
}
