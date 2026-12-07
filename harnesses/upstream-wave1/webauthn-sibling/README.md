# webauthn-sibling — sibling-entry-point differential, pair 3

go-webauthn/webauthn v0.18.2 (Keyorix pin, see `PINS`). The registration
(attestation) path and the authentication (assertion) path parse overlapping
structures through separate entry points. The same bytes through both routes
must give the same accept/reject decision and the same parsed values.

| pair | route A (registration) | route B (assertion / credential) | target |
|---|---|---|---|
| P1 authenticator data | attestation object (fmt none) -> `ParseCredentialCreationResponseBytes` | `ParseCredentialRequestResponseBytes` | `FuzzWebAuthnSiblingAuthData` |
| P2 COSE key | authData -> parse -> `Verify` -> stored key | `webauthncose.ParsePublicKey` on submitted and stored key | `FuzzWebAuthnSiblingKey` |
| P3a envelope | creation parse of id/rawId/type/attachment/extension results | request parse of the same members | `FuzzWebAuthnSiblingEnvelope` |
| P3b body APIs | `...Bytes` vs `...Body` vs `json.Unmarshal`+`Parse`, creation and request | | `FuzzWebAuthnSiblingBody` |

Oracles are named in `oracles_test.go`; failures print oracle names and counts
only, never input bytes.

## Calibration (`calibration_test.go`)

- `TestControlRunNoFlags`: unmodified routes, all seeds and trigger inputs -> 0 flags.
- `TestPlantedDefectsFlagged`: D1 (assertion tolerates leftover authData), D2
  (registration stores a corrupted key), D3 (assertion accepts a zero-length
  credential id). Each is flagged by its own pair's oracle and by no other.
- Waivers (narrow, `WAVE1_NO_WAIVERS=1` disables them; each has a canary that
  goes red when the difference stops reproducing):
  - W1: AT flag clear -> registration rejects by design, assertion accepts.
  - W2: fmt none registration enrolls a key `ParsePublicKey` rejects (only the
    "rejected in both submitted and stored form" case). **Candidate defect,
    not triaged** — see the PR description.

## Running

    go test ./...                                   # seeds, calibration, canaries
    WAVE1_NO_WAIVERS=1 go test -run 'Canary|Waivers' ./...
    go test -run '^$' -fuzz '^FuzzWebAuthnSiblingKey$' -fuzztime 90s -parallel 2 .

Long runs: `../run-wave.sh --only webauthn-sibling ...` on pve01.
