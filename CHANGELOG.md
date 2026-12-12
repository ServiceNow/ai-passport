# Changelog

## Unreleased

- Revocation Check v1 §3.1: a pair that is a withdrawn binding of a subject under revocation
  does not resolve on another subject until the revocation is lifted; the responder answers
  `binding_revoked`. New vector R34. A responder that answered such a pair as resolved now
  answers revoked.
- AI Passport v1 §3.3: an issuer MUST NOT list such a pair in an active Passport. Answers #13.

## 1.0-draft.1 (2026-10-22)

First public draft.

- AI Passport v1 and AI Passport Revocation Check v1.
- A conformance suite (`conformance/run.py`) that tests a verifier, caller or responder,
  with 155 test vectors, a reference implementation and a self-test.
- A one-screen example of a gateway's check (`conformance/examples/gateway_check.py`).
