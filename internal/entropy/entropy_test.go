package entropy

import (
	"math"
	"testing"
)

func TestShannonHandComputed(t *testing.T) {
	cases := []struct {
		in   string
		want float64
	}{
		{"", 0},
		{"aaaa", 0},
		{"ab", 1},
		{"abcd", 2},
		{"aaaabbbb", 1},
	}
	for _, c := range cases {
		if got := Shannon(c.in); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("Shannon(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		in   string
		want Charset
	}{
		{"deadbeef00", Hex},
		{"abc123XYZ", Base62},
		{"ab+/cd==", Base64},
		{"abc_123", Other},
	}
	for _, c := range cases {
		if got := Classify(c.in); got != c.want {
			t.Errorf("Classify(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestCandidateRules(t *testing.T) {
	if Candidate("short") {
		t.Fatal("short tokens are not candidates")
	}
	if Candidate("abc def ghi jkl mno pqr") {
		t.Fatal("tokens with spaces are not candidates")
	}
	if !Candidate("abcdefghij0123456789") {
		t.Fatal("20-char alphanumeric token should be a candidate")
	}
	if !IsHighEntropy("aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5hJ7k") {
		t.Fatal("random base62 token should clear the floor")
	}
	if IsHighEntropy("aaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatal("repeated characters must not clear the floor")
	}
}

func TestLikelyBenign(t *testing.T) {
	benign := []string{
		"123456789012345678901234567890",
		"550e8400-e29b-41d4-a716-446655440000",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	for _, s := range benign {
		if !IsLikelyBenign(s) {
			t.Errorf("expected %q to be benign", s)
		}
	}
	if IsLikelyBenign("aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5hJ7k") {
		t.Fatal("random token must not be benign")
	}
}
