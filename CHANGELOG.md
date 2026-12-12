# Changelog

## Unreleased

- AI Passport v1 §8.1, §8.3, §8.5: `risk_classification` takes an optional `assessed_at`, the
  date the organisation last assessed or confirmed it for the asset as the revision describes
  it. "Assessed" is stated to mean assessed for that revision; an absent `assessed_at` is
  unknown and fails a check that needs it. Additive. Answers #8.

## 1.0-draft.1 (2026-10-22)

First public draft.

- AI Passport v1 and AI Passport Revocation Check v1.
- A conformance suite (`conformance/run.py`) that tests a verifier, caller or responder,
  with 155 test vectors, a reference implementation and a self-test.
- A one-screen example of a gateway's check (`conformance/examples/gateway_check.py`).
