package config

import (
	"encoding/json"
	"testing"
)

// FuzzParse checks that arbitrary configuration bytes either fail with a typed
// error or parse into a file that survives a JSON round trip.
func FuzzParse(f *testing.F) {
	seeds := []string{
		``,
		`{}`,
		`{"policy":{"minConfidence":"high","failClosed":false}}`,
		`{"detection":{"maxCommits":50,"strictLargeFiles":true}}`,
		`{"detection":{"maxCommits":-1}}`,
		`{"policy":{"blockSeverities":["bogus"]}}`,
		`{"allowlist":{"values":["\u0000"]}}`,
		`{"policy":{"failClosed":true}} trailing`,
		`{"policy":{"failClosed":true}}{"policy":{}}`,
		`{"$schema":"x","unknown":{}}`,
		`null`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Parse(data)
		if err != nil {
			if _, ok := err.(*Error); !ok {
				t.Fatalf("untyped error: %T %v", err, err)
			}
			return
		}
		encoded, err := json.Marshal(file)
		if err != nil {
			t.Fatalf("parsed config cannot be marshalled: %v", err)
		}
		if _, err := Parse(encoded); err != nil {
			t.Fatalf("round-tripped config does not re-parse: %v\n%s", err, encoded)
		}
	})
}
