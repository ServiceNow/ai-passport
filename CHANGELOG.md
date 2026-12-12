# Changelog

## Unreleased

- Revocation Check v1 §5.4, §5.7: ending a lapse by issuing a successor is a change of
  revocation state, and the responder MUST increase `state_version` when it does. Only the
  start of a lapse may leave it unchanged. New caller vector C42. Answers #5.

## 1.0-draft.1 (2026-10-22)

First public draft.

- AI Passport v1 and AI Passport Revocation Check v1.
- A conformance suite (`conformance/run.py`) that tests a verifier, caller or responder,
  with 155 test vectors, a reference implementation and a self-test.
- A one-screen example of a gateway's check (`conformance/examples/gateway_check.py`).
