# Changelog

## Unreleased

- AI Passport v1 §3.3: a verifier MAY attribute a delegated call to the outermost actor
  (`act`) of a token it accepts, using the actor's `iss` (or the token's) and `sub`.
  Optional, so no conforming verifier allows more than before.
- AI Passport v1 §14: a token that names an actor the verifier cannot resolve is not a call
  from a user alone, and a verifier SHOULD NOT allow it because no Passport applies.
  Answers #12.
- AI Passport v1 §12: new item 17, call chains, as planned work.
- AI Passport v1 §14: the revocation answer about an asset does not cover the callers that
  handed it work. A verifier that knows of an upstream asset SHOULD re-check it while the
  work runs. Answers #7.

## 1.0-draft.1 (2026-10-22)

First public draft.

- AI Passport v1 and AI Passport Revocation Check v1.
- A conformance suite (`conformance/run.py`) that tests a verifier, caller or responder,
  with 155 test vectors, a reference implementation and a self-test.
- A one-screen example of a gateway's check (`conformance/examples/gateway_check.py`).
