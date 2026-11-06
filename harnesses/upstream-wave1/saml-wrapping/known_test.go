package samlwrap

// Known differences: none at the time of writing. A waiver added here must
// carry a canary that fails when the behaviour goes away (see
// etree-xmldsig-sibling/known_test.go), and WAVE1_NO_WAIVERS=1 must turn it off.
//
// Documents are always signed, serialized and reparsed before they reach the
// service provider (gen_test.go signed()). That is deliberate: SignEnveloped
// returns a tree whose Signature has a stale parent and index
// (KFZ-2026-040, goxmldsig#209), so validating the in-memory tree would test
// that bug, not the wrapping defence.
