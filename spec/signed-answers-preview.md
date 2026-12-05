# AI Passport Signed Revocation Answers (Preview)

**Version:** 0.1-preview (2026-12-05) · **Status:** Preview · **Conformance:** responder, caller ·
**Licence:** Community Specification License 1.0 ([LICENSE.md](LICENSE.md))

This preview proposes how a responder signs a Revocation Check v1 answer, so that a caller can
later show what it was told. It answers the questions of issue #11 (Revocation Check v1 §8
q2, "evidence") and proposes one key rule for answers and for the SSF events of #4.

> **Preview.** No compatibility promise (`VERSIONING.md`). It changes nothing in Revocation
> Check v1 and only adds members to an answer. The reference and Go callers ignore members
> they do not read, so they apply a signed answer as today, but v1 does not promise that of
> every caller (unlike AIP§3 for a Passport); a caller that rejects them treats a signed answer
> as revoked. Whether v1 should promise it is open question 1 (§8). Nothing here lets a caller
> proceed where Revocation Check v1 denies. A signed answer is evidence only; it does not let a
> caller ride out an outage or accept a stapled answer (§7).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, REQUIRED, RECOMMENDED and MAY are to be
interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear
in all capitals. RC§m.n is Revocation Check v1 §m.n; AIP§m.n is AI Passport v1 §m.n.

---

## 1. A signed answer

```json
{ "subject": "7a1f3c9e5b2d4e8f9a0b1c2d3e4f5a6b", "revoked": false, "revoked_scopes": [],
  "min_required_revision": 1, "evaluated_at": "2026-10-15T14:03:11Z",
  "state_version": 12,
  "issuer": "https://issuer.example.com",
  "asked": { "subject": "7a1f3c9e5b2d4e8f9a0b1c2d3e4f5a6b" },
  "max_age": 60,
  "signatures": [ { "protected": "eyJhbGciOiJFUzI1NiIsImtpZCI6ImEtMjAyNi0xMCIsInR5cCI6ImFpLXBhc3Nwb3J0LWFuc3dlcitqd3MifQ",
                    "signature": "…" } ] }
```

It is the body of RC§5.1 with four members added:

| Member | Type | Meaning |
|---|---|---|
| `issuer` | string | the issuer the responder answers for, equal to the Passport's `issuer` (AIP§9.1) |
| `asked` | object | what the request asked, after percent-decoding: `{subject}`, or `{authority, identifier}` when asked by identity (RC§3.1) |
| `max_age` | integer | seconds after `evaluated_at` during which the answer may be acted on; equal to the `max-age` of the `Cache-Control` sent with it, and 0 when that is absent, 0, `no-store` or `no-cache` |
| `signatures` | array | exactly one entry, as in AIP§4 |

The signature is made as for a Passport (AIP§4): a JWS with detached content over the answer
with `signatures` removed, serialized per RFC 8785. The protected header carries `alg`, `kid`
and `typ`, and does not carry `b64` or `crit`. `typ` MUST be `ai-passport-answer+jws`, compared
case-insensitively. `ES256` is mandatory to implement. A verifier of answers MUST reject any
other `typ`, an answer with other than one signature, and a body with duplicate member names.

The signature commits to the three things #11 asks for: the body of today, what was asked
(the request's subject or identity, and the issuer, which today's body does not name), and
the responder's limit, counted from the signed `evaluated_at` and not from `Age`, which nothing
signs.

## 2. Responders

A responder MAY sign its 200 answers. A responder that signs:

- MUST sign with a key from the issuer's answer key set (§3);
- MUST set `max_age` from the `Cache-Control` it sends with the same answer;
- MUST NOT change what it answers because it signs: the members of RC§5.1 and the status
  code are those it would send unsigned.

Other status codes are not signed: a caller treats them as revoked whatever they carry
(RC§5.2).

A Tier 1 answer does not depend on who asked, so it stays cacheable as RC§5.3 describes, and
a caller needs no new request header to receive it. A caller that does not read the added
members applies the answer exactly as today; the reference caller (`valid_answer` in
`conformance/vectors/generate.py`) and the Go caller example (`validAnswer` in
`conformance/examples/go-caller/main.go`) read only the members of RC§5.1.

## 3. Keys

### 3.1 The answer key set

An issuer that has answers signed MUST publish its answer keys as a JWKS (RFC 7517) at a
stable URI, separate from the JWKS of AIP§9. A caller MUST be configured with that URI out of
band, beside the issuer's JWKS URI (AIP§9.1), and MUST NOT discover it from an answer or a
Passport. A key MUST NOT appear in both sets. A Passport verifier never consults the answer
key set.

Of the three arrangements in #11, this is the one that keeps answer keys out of every v1
verifier. A v1 verifier accepts a Passport signed by any key in the JWKS configured for its
issuer, with any `alg` that key carries (AIP§4, §9.1). A marker on the key is one it does not
read, and `typ` is chosen by whoever signs, so a forger holding an answer key could mark a
Passport as one. With one shared JWKS, compromising a responder would let its key forge
Passports for v1 verifiers, and VERSIONING rule 1 forbids that. The cost is a second URI per
issuer, which a caller configures where it already configures the first.

### 3.2 Responders at another origin

Where the configured responder is at another origin (AIP§9.1), the responder signs, with a
key the issuer published in its answer key set. A caller keeps one answer key set per issuer,
and the issuer answers for every key it publishes there. No delegation document is needed,
and none is signed with a Passport key, which AIP§9 does not allow.

### 3.3 Events (#4)

The same rule covers the SSF events of #4: an issuer's transmitter signs events with keys a
Passport verifier never consults. SSF already gives a transmitter its own `jwks_uri` in its
configuration metadata; that set MUST NOT hold a Passport key. One sentence in AIP§9 would
cover both: an issuer's Passport keys sign nothing but Passports, and its other keys are
published in sets that no Passport verifier is configured with.

### 3.4 How long keys stay verifiable

An answer kept as evidence outlives the Passport it was about. An issuer that has answers
signed MUST state an evidence period, and MUST keep a retired answer key in the set for at
least that period after the last answer signed with it. A caller that keeps answers longer
than the issuer's evidence period SHOULD keep the key set as it was when it received them.

A leaked answer key can sign answers with any `evaluated_at`, including backdated ones, and
removing the key from the set does not undo that: it only stops every answer the key ever
signed from verifying, honest ones included. A signed answer therefore cannot, by itself,
show that it existed before a compromise. A caller that needs that SHOULD fix each answer in
time when it receives it, with a time-stamp token (RFC 3161) over the answer, or an entry in
a log that the caller does not control. An issuer that withdraws an answer key after a
compromise SHOULD say from when it was compromised; whether that belongs in the key set or
elsewhere is open (§8).

## 4. Callers

A caller that is not configured with an answer key set for an issuer ignores the members of
§1 and applies RC v1 unchanged.

A caller configured to require signed answers from an issuer, for every action or only for
irreversible ones, MUST treat as revoked an answer:

- without exactly one signature that verifies under the issuer's answer key set;
- whose `issuer` differs from the Passport's `issuer`, or whose `asked` differs from what the
  caller asked;
- whose `max_age` is absent or not an integer of 0 or more.

`max_age` can only shorten what RC§5.3 allows. A caller MUST NOT apply a signed answer later
than `evaluated_at` plus `max_age` plus the clock skew it allows (AIP§14), nor beyond its
`Cache-Control`, and where the two differ, the shorter applies.

## 5. What a signed answer shows

*Informative.* Kept with the time the caller received it, a signed answer shows that the
responder answered this for this subject, and for this issuer and request, at
`evaluated_at`, and how long it allowed the answer to be acted on. This rules out the third
case in #11's scenario, an invented answer. It does not show who asked, or when the caller
acted. Those come from the caller's own records, and `evaluated_at` and the caller's clock
may differ by the skew of AIP§14, which is up to 5 minutes, far more than the 5-second
default limit for irreversible actions. A record the caller makes at receipt, fixed in time
as §3.4 describes, is what bounds the gap between the answer and the action.

A caller keeping an answer as evidence SHOULD keep the body bytes as received, the
`Cache-Control` and `Age` field values, and its own time of receipt. The signature is over
the RFC 8785 form, so the answer can be checked again from the bytes alone.

**Privacy.** A signed `reason` and `state_version` are provable to anyone the caller shows the
answer to, for as long as it is kept (RC§11). A responder MAY omit `reason` from answers to a
caller not authorized to see it, as RC§11 already allows, and SHOULD do so when it signs.

## 6. Tier 2: an answer tied to one action

*Optional for callers and for responders.* A caller MAY ask a responder that supports it for
an answer tied to information the caller volunteers:

```
GET /revocation?subject=7a1f3c9e5b2d4e8f9a0b1c2d3e4f5a6b&commitment=uSRzqnKpZrF6qTbt-ACGndznoa4MfYfxL0K7dQw1B3Y
```

`commitment` is the base64url, without padding, of SHA-256 over a random salt of at least 16
bytes followed by whatever the caller wants to commit to, such as a digest of the action. The
responder learns nothing about the action from it, so the request still never names the
action (RC§4, RC§5.3). The responder copies it into `asked.commitment` and signs, and MUST
send the answer with `Cache-Control: no-store` and `max_age` 0, since it answers one request.

RC§4 does not say what a v1 responder does with a parameter it does not know: the reference
responder ignores it, and another may answer 400, which a caller treats as revoked. So a
caller MUST send `commitment` only to a responder it has configured as supporting it, and a
caller requiring Tier 2 MUST treat as revoked an answer whose signed `asked` does not carry
the commitment it sent. Under a limit of 0 (RC§5.3) the caller already asks once per action, so Tier 2
costs no more requests than Tier 1. That is also where evidence matters most.

## 7. Stapling and outages

*Informative.* The same signed form would serve stapling and outage survival, since it carries
the issuer, what was asked and the limit, which a recipient that saw neither the request nor
the headers needs. This preview permits neither. A stapled or held answer is acted on later,
by a party that did not ask, and with the skew of AIP§14 an answer with `max_age` 60 could be
acted on up to 6 minutes after `evaluated_at`. Whether that is acceptable, and what a
presenter learns about the subject's state, is the trade-off of RC§8 q2.

## 8. Open questions

1. Should Revocation Check v1 say that a caller ignores members of an answer it does not
   recognize, as AIP§3 says of a Passport? The reference caller and the Go caller example
   already do, and this preview relies on it.
2. Where does an issuer publish its evidence period (§3.4), and the time from which a
   withdrawn answer key was compromised?
3. Should a responder that signs some answers sign all of them, so that a missing signature
   from that responder is itself a signal?
