package report

import (
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"short", ""},
		{"1234567", ""},
		{"12345678", "1234"},
		{"1234567890123456", "1234"},
		{"AKIAIOSFODNN7Q2FABCD", "AKIA…ABCD"},
		{"ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_…6789"},
		{"héllo-wörld-ünïcode-value", "héll…alue"},
	}
	for _, c := range cases {
		if got := Mask(c.in); got != c.want {
			t.Errorf("Mask(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestMaskNeverLeaksFullValue is the property test behind O4: no input yields
// its own full value, and short values yield nothing.
func TestMaskNeverLeaksFullValue(t *testing.T) {
	for n := 0; n < 200; n++ {
		value := strings.Repeat("a", n)
		got := Mask(value)
		if n < 8 && got != "" {
			t.Fatalf("Mask of %d-char value must be empty, got %q", n, got)
		}
		if n >= 8 && got == value {
			t.Fatalf("Mask returned the full %d-char value", n)
		}
		if n > 16 {
			if !strings.Contains(got, "…") {
				t.Fatalf("Mask of long value %q missing ellipsis", got)
			}
			if len([]rune(got)) != 9 {
				t.Fatalf("Mask of long value %q should be 4+1+4 runes", got)
			}
		}
	}
}

func TestMaskPreviewDisabled(t *testing.T) {
	if p := MaskPreview("AKIAIOSFODNN7Q2FABCD", false); p != nil {
		t.Fatalf("preview should be nil when disabled, got %q", *p)
	}
	if p := MaskPreview("short", true); p != nil {
		t.Fatal("preview should be nil for values under 8 characters")
	}
	if p := MaskPreview("AKIAIOSFODNN7Q2FABCD", true); p == nil || *p != "AKIA…ABCD" {
		t.Fatalf("unexpected preview %v", p)
	}
}

func TestFindingIDDeterministic(t *testing.T) {
	a := FindingID("aws-access-key-id", "deploy/aws.env", 3, "5f2c1a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39", "AKIAIOSFODNN7Q2FABCD")
	b := FindingID("aws-access-key-id", "deploy/aws.env", 3, "5f2c1a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39", "AKIAIOSFODNN7Q2FABCD")
	if a != b {
		t.Fatal("finding ID is not deterministic")
	}
	if len(a) != 12 {
		t.Fatalf("finding ID must be 12 chars, got %d", len(a))
	}
	if c := FindingID("aws-access-key-id", "deploy/aws.env", 4, "5f2c1a9e8b7d6c5f4e3d2c1b0a9f8e7d6c5b4a39", "AKIAIOSFODNN7Q2FABCD"); c == a {
		t.Fatal("line must participate in the ID")
	}
	// Length-prefixing prevents ambiguous concatenations.
	if x, y := FindingID("ab", "c", 1, "d", "e"), FindingID("a", "bc", 1, "d", "e"); x == y {
		t.Fatal("ambiguous concatenation produced the same ID")
	}
}

func TestNormalizeValue(t *testing.T) {
	if got := NormalizeValue("  a b\t c "); got != "a b c" {
		t.Fatalf("NormalizeValue = %q", got)
	}
}
