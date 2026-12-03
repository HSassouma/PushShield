package rules

import (
	"strings"

	"github.com/pushshield/pushshield/internal/entropy"
)

const rotate = "Remove the credential from the commit, rotate it with the provider, and purge it from history before pushing."

// Definitions returns the built-in rule set.
func Definitions() []*Rule {
	return []*Rule{
		// ---- Cloud / infrastructure -------------------------------------
		{
			ID: "aws-access-key-id", Description: "AWS access key ID added in this commit.",
			Prefilter: []string{"AKIA", "ASIA", "ABIA", "ACCA", "AGPA", "AIDA", "AIPA", "ANPA", "ANVA", "APKA", "AROA", "ASCA"},
			Category:  CatCloud, Severity: SevHigh, BaseConfidence: ConfHigh,
			Pattern:     `\b((?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16})\b`,
			SecretGroup: 1, ContextKeywords: []string{"aws", "access", "key", "iam"},
			Remediation: "Remove the key from the commit, rotate it in AWS IAM, and purge it from history before pushing.",
			Validator:   func(v string) bool { return len(v) == 20 && !IsPlaceholder(v) },
		},
		{
			ID: "aws-secret-access-key", Description: "AWS secret access key added in this commit.",
			Prefilter: []string{"secret"},
			Category:  CatCloud, Severity: SevCritical, BaseConfidence: ConfMedium,
			Pattern:     `(?i)\b(?:aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret[_-]?key|secret[_-]?access[_-]?key)\b\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})`,
			SecretGroup: 1, RequireContext: true, ContextKeywords: []string{"aws", "secret"},
			EntropyFloor: 4.0, Remediation: rotate,
			Validator: func(v string) bool { return len(v) == 40 && entropy.Shannon(v) >= 4.0 && !IsPlaceholder(v) },
		},
		{
			ID: "gcp-api-key", Description: "Google Cloud API key added in this commit.",
			Prefilter: []string{"AIza"},
			Category:  CatCloud, Severity: SevHigh, BaseConfidence: ConfHigh,
			Pattern:     `\b(AIza[0-9A-Za-z_\-]{35})\b`,
			SecretGroup: 1, ContextKeywords: []string{"google", "gcp", "api", "key"},
			Remediation: rotate,
			Validator:   func(v string) bool { return len(v) == 39 && !IsPlaceholder(v) },
		},
		{
			ID: "gcp-service-account-key", Description: "Google service-account private key added in this commit.",
			Prefilter: []string{"private_key"},
			Category:  CatCloud, Severity: SevCritical, BaseConfidence: ConfCertain,
			Pattern:     `"private_key"\s*:\s*"-----BEGIN [A-Z ]*PRIVATE KEY-----`,
			SecretGroup: 0, ContextKeywords: []string{"private_key", "service_account"},
			Remediation: "Delete the service-account key JSON from the commit, rotate the key in Google Cloud IAM, and purge it from history before pushing.",
		},
		{
			ID: "azure-storage-account-key", Description: "Azure storage account key added in this commit.",
			Prefilter: []string{"accountkey"},
			Category:  CatCloud, Severity: SevCritical, BaseConfidence: ConfHigh,
			Pattern:     `(?i)AccountKey\s*=\s*([A-Za-z0-9+/]{86}==)`,
			SecretGroup: 1, ContextKeywords: []string{"accountkey", "azure", "storage"},
			Remediation: "Rotate the storage account key in the Azure portal, remove it from the commit, and purge it from history.",
		},
		{
			ID: "azure-connection-string", Description: "Azure storage connection string with an embedded key.",
			Prefilter: []string{"defaultendpointsprotocol"},
			Category:  CatCloud, Severity: SevCritical, BaseConfidence: ConfHigh,
			Pattern:     `(?i)DefaultEndpointsProtocol=https?;AccountName=[^;\s]+;AccountKey=[A-Za-z0-9+/=]{40,};?`,
			SecretGroup: 0, ContextKeywords: []string{"accountkey", "azure"},
			Remediation: "Rotate the storage account key in the Azure portal, remove the connection string from the commit, and purge it from history.",
		},
		{
			ID: "digitalocean-token", Description: "DigitalOcean personal access token added in this commit.",
			Prefilter: []string{"dop_v1_"},
			Category:  CatCloud, Severity: SevHigh, BaseConfidence: ConfCertain,
			Pattern:     `\b(dop_v1_[a-f0-9]{64})\b`,
			SecretGroup: 1, ContextKeywords: []string{"digitalocean", "do", "token"},
			Remediation: "Revoke the token in the DigitalOcean control panel, remove it from the commit, and purge it from history.",
		},

		// ---- Source control and SaaS -------------------------------------
		{
			ID: "github-pat", Description: "GitHub personal access token added in this commit.",
			Prefilter: []string{"ghp_"},
			Category:  CatToken, Severity: SevHigh, BaseConfidence: ConfCertain,
			Pattern:     `\b(ghp_[A-Za-z0-9]{36})\b`,
			SecretGroup: 1, ContextKeywords: []string{"github", "token"},
			Remediation: "Revoke the token on GitHub, remove it from the commit, and purge it from history before pushing.",
		},
		{
			ID: "github-fine-grained-pat", Description: "GitHub fine-grained personal access token added in this commit.",
			Prefilter: []string{"github_pat_"},
			Category:  CatToken, Severity: SevHigh, BaseConfidence: ConfCertain,
			Pattern:     `\b(github_pat_[A-Za-z0-9_]{20,})\b`,
			SecretGroup: 1, ContextKeywords: []string{"github", "token"},
			Remediation: "Revoke the token on GitHub, remove it from the commit, and purge it from history before pushing.",
		},
		{
			ID: "github-app-token", Description: "GitHub App installation token added in this commit.",
			Prefilter: []string{"ghs_", "ghu_"},
			Category:  CatToken, Severity: SevHigh, BaseConfidence: ConfCertain,
			Pattern:     `\b((?:ghs_|ghu_)[A-Za-z0-9]{36})\b`,
			SecretGroup: 1, ContextKeywords: []string{"github", "token"},
			Remediation: "Revoke the token on GitHub, remove it from the commit, and purge it from history before pushing.",
		},
		{
			ID: "github-oauth-token", Description: "GitHub OAuth token added in this commit.",
			Prefilter: []string{"gho_"},
			Category:  CatToken, Severity: SevHigh, BaseConfidence: ConfCertain,
			Pattern:     `\b(gho_[A-Za-z0-9]{36})\b`,
			SecretGroup: 1, ContextKeywords: []string{"github", "oauth"},
			Remediation: "Revoke the token on GitHub, remove it from the commit, and purge it from history before pushing.",
		},
		{
			ID: "openai-api-key", Description: "OpenAI API key added in this commit.",
			Prefilter: []string{"sk-"},
			Category:  CatAPIKey, Severity: SevHigh, BaseConfidence: ConfHigh,
			Pattern:     `\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,})\b`,
			SecretGroup: 1, ContextKeywords: []string{"openai", "api", "key"},
			Remediation: "Revoke the key in the OpenAI dashboard, remove it from the commit, and purge it from history.",
			Validator:   func(v string) bool { return !IsPlaceholder(v) && entropy.Shannon(v) > 3.0 },
		},
		{
			ID: "stripe-live-key", Description: "Stripe live secret key added in this commit.",
			Prefilter: []string{"_live_"},
			Category:  CatAPIKey, Severity: SevCritical, BaseConfidence: ConfCertain,
			Pattern:     `\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b`,
			SecretGroup: 1, ContextKeywords: []string{"stripe", "key"},
			Remediation: "Roll the key in the Stripe dashboard, remove it from the commit, and purge it from history.",
		},
		{
			ID: "stripe-test-key", Description: "Stripe test-mode key added in this commit (test credentials cannot move money).",
			Prefilter: []string{"_test_"},
			Category:  CatAPIKey, Severity: SevMedium, BaseConfidence: ConfCertain, TestMode: true,
			Pattern:     `\b((?:sk|rk)_test_[A-Za-z0-9]{16,})\b`,
			SecretGroup: 1, ContextKeywords: []string{"stripe", "key"},
			Remediation: "Remove the test key from the commit if it is not intended for test fixtures; rotate it in the Stripe dashboard.",
		},
		{
			ID: "slack-token", Description: "Slack token added in this commit.",
			Prefilter: []string{"xox"},
			Category:  CatToken, Severity: SevHigh, BaseConfidence: ConfHigh,
			Pattern:     `\b(xox[baprs]-[A-Za-z0-9-]{10,})\b`,
			SecretGroup: 1, ContextKeywords: []string{"slack", "token", "bot"},
			Remediation: "Revoke the token in the Slack app settings, remove it from the commit, and purge it from history.",
		},
		{
			ID: "slack-webhook", Description: "Slack incoming webhook URL added in this commit.",
			Prefilter: []string{"hooks.slack.com"},
			Category:  CatWebhook, Severity: SevHigh, BaseConfidence: ConfCertain,
			Pattern:     `(https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,})`,
			SecretGroup: 1, ContextKeywords: []string{"slack", "webhook"},
			Remediation: "Regenerate the webhook in Slack, remove the URL from the commit, and purge it from history.",
		},
		{
			ID: "discord-webhook", Description: "Discord webhook URL with token added in this commit.",
			Prefilter: []string{"discord"},
			Category:  CatWebhook, Severity: SevHigh, BaseConfidence: ConfCertain,
			Pattern:     `(https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{15,}/[A-Za-z0-9_\-]{20,})`,
			SecretGroup: 1, ContextKeywords: []string{"discord", "webhook"},
			Remediation: "Delete the webhook in Discord, remove the URL from the commit, and purge it from history.",
		},
		{
			ID: "npm-token", Description: "npm access token added in this commit.",
			Prefilter: []string{"npm_"},
			Category:  CatToken, Severity: SevHigh, BaseConfidence: ConfCertain,
			Pattern:     `\b(npm_[A-Za-z0-9]{36})\b`,
			SecretGroup: 1, ContextKeywords: []string{"npm", "token"},
			Remediation: "Revoke the token on npmjs.com, remove it from the commit, and purge it from history.",
		},
		{
			ID: "pypi-token", Description: "PyPI API token added in this commit.",
			Prefilter: []string{"pypi-"},
			Category:  CatToken, Severity: SevHigh, BaseConfidence: ConfHigh,
			Pattern:     `\b(pypi-[A-Za-z0-9_\-]{40,})\b`,
			SecretGroup: 1, ContextKeywords: []string{"pypi", "token"},
			Remediation: "Revoke the token on pypi.org, remove it from the commit, and purge it from history.",
		},

		// ---- Key material and tokens ------------------------------------
		{
			ID: "private-key-header", Description: "Private key block added in this commit.",
			Prefilter: []string{"private key"},
			Category:  CatPrivateKey, Severity: SevCritical, BaseConfidence: ConfCertain,
			Pattern:     `-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`,
			SecretGroup: 0, ContextKeywords: []string{"private", "key"},
			Remediation: "Remove the private key from the commit, rotate the key pair, and purge it from history before pushing.",
		},
		{
			ID: "private-key-block", Description: "Private key block added in this commit.",
			Prefilter: []string{"private key"},
			Category:  CatPrivateKey, Severity: SevCritical, BaseConfidence: ConfCertain,
			Pattern:     `(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)`,
			SecretGroup: 0, Multiline: true,
			Remediation: "Remove the private key from the commit, rotate the key pair, and purge it from history before pushing.",
		},
		{
			ID: "jwt", Description: "JSON Web Token added in this commit.",
			Prefilter: []string{"eyJ"},
			Category:  CatJWT, Severity: SevMedium, BaseConfidence: ConfHigh,
			Pattern:     `\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b`,
			SecretGroup: 1, ContextKeywords: []string{"jwt", "token", "authorization"},
			Remediation: "Revoke the token, remove it from the commit, and purge it from history. JWTs are bearer credentials.",
		},
		{
			ID: "jwt-secret", Description: "JWT signing secret added in this commit.",
			Prefilter: []string{"jwt"},
			Category:  CatJWT, Severity: SevHigh, BaseConfidence: ConfMedium,
			Pattern:     `(?i)\b(?:jwt[_-]?secret|jwt[_-]?signing[_-]?key)\b\s*[:=]\s*["']?([A-Za-z0-9_\-+/=]{16,})`,
			SecretGroup: 1, RequireContext: true, ContextKeywords: []string{"jwt", "secret"},
			Remediation: rotate,
		},
		{
			ID: "bearer-token", Description: "Bearer token added in this commit.",
			Prefilter: []string{"bearer"},
			Category:  CatToken, Severity: SevMedium, BaseConfidence: ConfMedium,
			Pattern:     `(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)`,
			SecretGroup: 1, ContextKeywords: []string{"authorization", "bearer", "token"},
			Remediation: rotate,
			Validator:   func(v string) bool { return !IsPlaceholder(v) },
		},

		// ---- Data stores ------------------------------------------------
		{
			ID: "database-uri", Description: "Database connection URI with an embedded password.",
			Prefilter: []string{"://"},
			Category:  CatDatabase, Severity: SevCritical, BaseConfidence: ConfHigh,
			Pattern:     `\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^\s:@/]+:[^\s@/]{3,}@[^\s/'"` + "`" + `]+`,
			SecretGroup: 0, ContextKeywords: []string{"://", "password", "database"},
			Remediation: "Rotate the database password, remove the URI from the commit, and purge it from history. A committed credential must be treated as leaked even after deletion.",
			Validator:   func(v string) bool { return !uriPasswordPlaceholder(v) },
		},

		// ---- Generic ----------------------------------------------------
		{
			ID: "generic-secret-assignment", Description: "High-risk value assigned to a secret-named field.",
			Prefilter: []string{"key", "secret", "token", "password", "passwd", "pwd"},
			Category:  CatAPIKey, Severity: SevMedium, BaseConfidence: ConfMedium,
			Pattern:     `(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?token|password|passwd|pwd)\b\s*[:=]\s*["']?([A-Za-z0-9_\-+/=.]{12,})`,
			SecretGroup: 1, ContextKeywords: []string{"key", "secret", "token", "password"},
			EntropyFloor: 3.2,
			Remediation:  rotate,
			Validator: func(v string) bool {
				return !IsPlaceholder(v) && entropy.Shannon(v) >= 3.2
			},
		},
		{
			ID: "generic-api-key-field", Description: "API key field with a literal value.",
			Prefilter: []string{"key", "secret"},
			Category:  CatAPIKey, Severity: SevMedium, BaseConfidence: ConfMedium,
			Pattern:     `(?i)"(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret)"\s*:\s*"([A-Za-z0-9_\-+/=.]{16,})"`,
			SecretGroup: 1, ContextKeywords: []string{"key", "secret"},
			Remediation: rotate,
			Validator: func(v string) bool {
				return !IsPlaceholder(v) && entropy.Shannon(v) >= 3.2
			},
		},
		{
			ID: "webhook-url-with-token", Description: "Webhook URL carrying a token in its query string.",
			Prefilter: []string{"http"},
			Category:  CatWebhook, Severity: SevHigh, BaseConfidence: ConfMedium,
			Pattern:     `(https?://[^\s"'<>]{8,}[?&](?:token|key|secret|access_token|apikey)=[A-Za-z0-9._\-]{16,})`,
			SecretGroup: 1, ContextKeywords: []string{"webhook", "hook", "token"},
			Remediation: "Regenerate the webhook secret, remove the URL from the commit, and purge it from history.",
		},
	}
}

func uriPasswordPlaceholder(v string) bool {
	i := strings.Index(v, "://")
	if i < 0 {
		return true
	}
	rest := v[i+3:]
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return true
	}
	userinfo := rest[:at]
	colon := strings.Index(userinfo, ":")
	if colon < 0 {
		return true
	}
	pass := userinfo[colon+1:]
	if len(pass) < 3 {
		return true
	}
	return IsPlaceholder(pass)
}

// Default compiles the built-in rule set.
func Default() (*Registry, error) { return Compile(Definitions()) }
