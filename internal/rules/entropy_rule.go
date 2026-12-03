package rules

// EntropyRule is the metadata for entropy-detected candidates. It has no
// pattern: the engine supplies candidates through the charset detector.
var EntropyRule = &Rule{
	ID:             "high-entropy-secret",
	Description:    "High-entropy string in a secret-like context.",
	Category:       CatOther,
	Severity:       SevMedium,
	BaseConfidence: ConfLow,
	Detector:       DetEntropy,
	Remediation:    "If this value is a credential, remove it from the commit, rotate it, and purge it from history.",
}
