# Detection accuracy

This document records what the detector actually does on a labeled corpus. It is
a measurement, not a certification: the corpus is synthetic and small, so the
numbers below are evidence about these 69 cases, not proof of a real-world
detection rate.

## Dataset

`testdata/corpus/cases.json` contains 77 cases:

| Group | Count | Contents |
| --- | --- | --- |
| Positive | 39 | At least one case for each of the 28 shipped rules, plus variants (env file, clone URL, legacy key format, MySQL URI, `.npmrc`, OpenSSH, PKCS#8, PGP and DSA key material, JWT in a Cookie header, GitHub PAT in `.env`) |
| Negative | 38 | Documentation snippets, placeholders, environment indirection, templates, public keys and certificates, checksums, Docker digests, SRI hashes, lockfile integrity hashes, CSS data-URI fonts, Kubernetes secret references, key IDs, build revisions, password hashes, local URLs, UUIDs and prose |

Every credential is synthetic. No real secret is stored in the repository.
Positives cover all shipped categories: `cloud-credentials` (8), `token` (11),
`api-key` (6), `private-key` (6), `webhook` (3), `jwt` (3),
`database-credential` (2). The `password` category has no rule; the corpus does
not pretend otherwise.

Each case names one added line (or multi-line block), the file path, and the rule
or rules that may legitimately represent it. Negative cases name no rule.

## Methodology

`internal/corpus/corpus_test.go` renders every case as a one-commit
`git log -p` record and runs it through `scanner.Run` — the same parser,
registry, entropy detector, context analyzer, allowlist and precedence logic the
CLI and hook use. Configuration is `config.Defaults()` with no allowlist.

- **True positive**: a positive case produced an unsuppressed finding whose rule
  is one of the case's expected rules.
- **False positive**: a negative case produced any unsuppressed finding.
- **Precision** = TP / (TP + FP); **recall** = TP / (TP + FN).
- **FPR** = negative cases with any finding / all negative cases;
  **FNR** = missed positives / all positives.
- **Blocking** metrics apply the default policy (`critical`/`high` at
  `medium` confidence or above) to the same findings.

## Results (measured 2026-12-03)

Command:

```bash
go test ./internal/corpus -run TestDetectionAccuracy -v
```

```
corpus: 77 cases (39 positive, 38 negative)
detection: TP=39 FN=0 FP=1 TN=37
detection: precision=97.5% recall=100.0% FPR=2.6% FNR=0.0%
blocking:  TP=32 FN=7 FP=0 precision=100.0% recall=82.1%
```

Per-category recall: cloud 8/8, token 11/11, api-key 6/6, private-key 6/6,
webhook 3/3, jwt 3/3, database 2/2. Per-rule recall is 100% for every rule with
an unambiguous positive case, and the test now fails if any of them regresses.

The single false positive is a Slack webhook URL whose token component is
`XXXXXXXX…`. It is reported at `low`/`low` and never blocks; the placeholder
downgrade is working, but the finding is still emitted.

The seven positives that are detected but do not block under the default policy
are medium-severity by design: Stripe test keys (test mode is capped), JWT,
bearer token, generic secret assignment, generic JSON API-key field, and webhook
URLs whose host is `example.com` (placeholder downgrade to low).

## Interpretation

- These results **meet** the documented ≥95% recall / ≤5% raw-FPR targets on
  this corpus, and the test now enforces those targets rather than looser
  regression floors.
- They are **not** evidence that those targets hold on real repositories. The
  corpus has one or two examples per rule, written in the formats the rules
  already target, with no obfuscation, encoding, splitting across lines, or
  non-English context. A 39-case positive set cannot distinguish 95% from 100%
  real-world recall.
- Blocking precision is 100% here, but blocking recall is lower than raw recall
  because medium findings are intentionally non-blocking. A push containing only
  a JWT or a generic `password = "…"` assignment is reported, not stopped.

## Entropy noise controls

The first measurement exposed four avoidable false-positive classes, all fixed
without weakening pattern detection:

1. `KEY=value` was tokenized as one high-entropy token. Interior `=` now ends a
   token, so the value is evaluated on its own.
2. Package-integrity `sha512-…` strings are excluded as public digests.
3. Certificate/public-key files (`.pub`, `.crt`, `.cer`) skip entropy, as do
   lines labeled as checksums, integrity digests, key IDs, password hashes,
   build revisions, or inline `data:`/`;base64,` payloads.
4. Indirect references (`process.env.X`, `${X}`, `{{ x }}`, `<%= ENV[…] %>`,
   `getenv(…)`) are treated as placeholders.

Pattern rules still run on every line, including lines skipped by entropy.

## Reproduction and regression

The test fails if recall drops below 95%, if raw FPR exceeds 5%, if any negative
produces a blocking finding, or if per-rule recall for any unambiguously
represented rule regresses. With 38 negatives, one additional false positive
(5.3%) breaches the FPR gate, so the corpus must grow alongside any new
heuristic. To extend the corpus, add a case to `cases.json`; the test fails if a
shipped rule has no positive case.

## Limitations

- Synthetic credentials only; no real-world leak samples.
- 39 positives and 38 negatives: one new false positive moves FPR by 2.6
  percentage points.
- Only the formats the rules target are represented; unknown providers are
  covered only by entropy and the generic rules.
- No adversarial encoding, generated secrets, binary containers, or secrets
  split across lines/diff hunks.
- Accuracy on a real repository history is not measured. A larger corpus
  collected from public leak datasets (with synthetic regeneration) is the next
  step before making production accuracy claims.
