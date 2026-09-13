# libs harness (active rig on pve /root/libs-fuzz)
Standalone fuzz module for third-party libs keyorix hands untrusted bytes.
Targets: SAML (crewjam/saml), etree (beevik/etree), go-webauthn/x ASN.1.
JWT + WebAuthn targets remain in fuzz_test.go but are EXCLUDEd at runtime.
Corpus for all targets is under corpus/libs/ on this repo main.
