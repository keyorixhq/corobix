// gcpiam_mirror.go — a faithful, line-cited MIRROR of Keyorix's own GCP IAM
// Admin / IAM Credentials call sites, reproduced here because the real code
// lives under keyorix's internal/ tree and cannot be imported from this
// separate fuzz-corpus module (see harnesses/libs/README.md and the project
// CLAUDE.md for why the mirror approach is used for internal/ call sites).
//
// Mirrored against keyorix commit 793fe8dbba8b50828065bc2feed0723935ad03b5
// (branch ci/govulncheck, 2026-09-23), specifically:
//
//   - internal/dynamic/gcp.go       (GCPEngine.Issue, realGCPMinter.mintAccessToken)
//   - internal/rotation/gcpsa.go    (GCPServiceAccountKeyExecutor.GenerateUpstream,
//     gcpIAMClient.CreateKey/ListKeys/DeleteKey, evictableServiceAccountKey,
//     removeKeyByName)
//
// Every function below carries a comment naming the exact keyorix file:line
// range it reproduces. Logic is copied as-is, including any gaps found during
// review — this file intentionally does NOT "fix" anything; it exists to let
// the real (buggy or correct) behavior be exercised against a fake IAM REST
// endpoint via the actual google.golang.org/api generated client, pinned to
// keyorix's go.mod version (v0.297.0).
package libsfuzz

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	iam "google.golang.org/api/iam/v1"
	iamcredentials "google.golang.org/api/iamcredentials/v1"
)

// ---------------------------------------------------------------------------
// Mirror of internal/dynamic/gcp.go
// ---------------------------------------------------------------------------

// mirrorRealGCPMinter mirrors internal/dynamic/gcp.go:120 (realGCPMinter struct).
type mirrorRealGCPMinter struct{ svc *iamcredentials.Service }

// mirrorMintAccessToken mirrors internal/dynamic/gcp.go:130-145
// (realGCPMinter.mintAccessToken) verbatim, including the fact that it never
// inspects resp.AccessToken for emptiness before returning it as a successful
// mint — that omission is the object under test, not a bug introduced here.
func (m *mirrorRealGCPMinter) mirrorMintAccessToken(ctx context.Context, serviceAccount string, scopes []string, lifetime time.Duration) (string, time.Time, error) {
	name := "projects/-/serviceAccounts/" + serviceAccount
	req := &iamcredentials.GenerateAccessTokenRequest{Scope: scopes}
	if lifetime > 0 {
		req.Lifetime = fmt.Sprintf("%ds", int(lifetime.Seconds()))
	}
	resp, err := m.svc.Projects.ServiceAccounts.GenerateAccessToken(name, req).Context(ctx).Do()
	if err != nil {
		return "", time.Time{}, err
	}
	var expiry time.Time
	if resp.ExpireTime != "" {
		expiry, _ = time.Parse(time.RFC3339, resp.ExpireTime)
	}
	return resp.AccessToken, expiry, nil
}

// mirrorGCPIssueFields mirrors the credential-construction slice of
// internal/dynamic/gcp.go:90-103 (GCPEngine.Issue) — the part downstream of
// minter.mintAccessToken. Only the error return is checked before the token
// is placed into the "access_token" field and handed back as a successful
// Credential (Credential.Fields in the real code, a plain map here since the
// dynamic.Credential type is unexported/internal and not needed for this
// slice). This is the exact call shape confirmed by an internal/core trace
// (internal/core/dynamic_secrets.go:560, IssueLease): only `err` is checked
// there too, and no downstream validation anywhere in the chain up to
// persistence/API-response inspects Fields for emptiness.
func mirrorGCPIssueFields(ctx context.Context, minter *mirrorRealGCPMinter, serviceAccount string, scopes []string, lifetime time.Duration) (fields map[string]string, err error) {
	token, expiry, err := minter.mirrorMintAccessToken(ctx, serviceAccount, scopes, lifetime)
	if err != nil {
		return nil, fmt.Errorf("gcp: generate access token: %w", err)
	}
	fields = map[string]string{"access_token": token, "service_account": serviceAccount}
	if !expiry.IsZero() {
		fields["expiration"] = expiry.UTC().Format(time.RFC3339)
	}
	return fields, nil
}

// ---------------------------------------------------------------------------
// Mirror of internal/rotation/gcpsa.go
// ---------------------------------------------------------------------------

// mirrorGCPIAMClient mirrors internal/rotation/gcpsa.go:196 (gcpIAMClient).
type mirrorGCPIAMClient struct{ svc *iam.Service }

// mirrorListKeys mirrors internal/rotation/gcpsa.go:198-212 (gcpIAMClient.ListKeys).
type mirrorKeyInfo struct {
	Name           string
	Disabled       bool
	ValidAfterTime string
}

func (g *mirrorGCPIAMClient) mirrorListKeys(ctx context.Context, saName string) ([]mirrorKeyInfo, error) {
	resp, err := g.svc.Projects.ServiceAccounts.Keys.List(saName).KeyTypes("USER_MANAGED").Context(ctx).Do()
	if err != nil {
		return nil, err
	}
	keys := make([]mirrorKeyInfo, 0, len(resp.Keys))
	for _, k := range resp.Keys {
		keys = append(keys, mirrorKeyInfo{
			Name:           k.Name,
			Disabled:       k.Disabled,
			ValidAfterTime: k.ValidAfterTime,
		})
	}
	return keys, nil
}

// mirrorCreateKey mirrors internal/rotation/gcpsa.go:214-225 (gcpIAMClient.CreateKey)
// verbatim, INCLUDING the base64-decode step. This is the guarded path: unlike
// mirrorMintAccessToken above, gcpsa.go never gets a chance to accept an empty
// key silently at this layer because a base64.DecodeString of an empty string
// succeeds with an empty []byte, so the emptiness check lives one layer up
// in GenerateUpstream (mirrored below) — reproduced faithfully here too.
func (g *mirrorGCPIAMClient) mirrorCreateKey(ctx context.Context, saName string) (string, string, error) {
	key, err := g.svc.Projects.ServiceAccounts.Keys.Create(saName, &iam.CreateServiceAccountKeyRequest{}).Context(ctx).Do()
	if err != nil {
		return "", "", err
	}
	raw, err := base64.StdEncoding.DecodeString(key.PrivateKeyData)
	if err != nil {
		return "", "", fmt.Errorf("decode private key data: %w", err)
	}
	return key.Name, string(raw), nil
}

// mirrorDeleteKey mirrors internal/rotation/gcpsa.go:227-230 (gcpIAMClient.DeleteKey).
func (g *mirrorGCPIAMClient) mirrorDeleteKey(ctx context.Context, keyName string) error {
	_, err := g.svc.Projects.ServiceAccounts.Keys.Delete(keyName).Context(ctx).Do()
	return err
}

// mirrorEvictableServiceAccountKey mirrors internal/rotation/gcpsa.go:156-177
// (evictableServiceAccountKey) verbatim.
func mirrorEvictableServiceAccountKey(keys []mirrorKeyInfo) string {
	victim := ""
	var oldest time.Time
	haveOldest := false
	for _, k := range keys {
		if k.Name == "" {
			continue
		}
		if k.Disabled {
			return k.Name
		}
		t, err := time.Parse(time.RFC3339, k.ValidAfterTime)
		if !haveOldest || (err == nil && t.Before(oldest)) {
			victim = k.Name
			if err == nil {
				oldest = t
				haveOldest = true
			}
		}
	}
	return victim
}

// mirrorRemoveKeyByName mirrors internal/rotation/gcpsa.go:182-193 (removeKeyByName).
func mirrorRemoveKeyByName(keys []mirrorKeyInfo, victim string) []mirrorKeyInfo {
	out := make([]mirrorKeyInfo, 0, len(keys))
	removed := false
	for _, k := range keys {
		if !removed && k.Name == victim {
			removed = true
			continue
		}
		out = append(out, k)
	}
	return out
}

// mirrorPartialRotationError mirrors internal/rotation's PartialRotationError
// shape (rotation_executor.go, referenced from gcpsa.go:140-144) just enough
// to preserve the "delete failure still returns the new key material" control
// flow under fuzzing; the real type's fields are Value/Err, reproduced here
// as a plain error wrapper since nothing downstream in this harness inspects
// the Value payload as anything other than a string.
type mirrorPartialRotationError struct {
	Value string
	Err   error
}

func (e *mirrorPartialRotationError) Error() string { return e.Err.Error() }
func (e *mirrorPartialRotationError) Unwrap() error { return e.Err }

// mirrorGCPServiceAccountMaxKeys mirrors internal/rotation/gcpsa.go:20
// (gcpServiceAccountMaxKeys).
const mirrorGCPServiceAccountMaxKeys = 10

// mirrorGenerateUpstream mirrors internal/rotation/gcpsa.go:77-147
// (GCPServiceAccountKeyExecutor.GenerateUpstream) verbatim from the point
// after the allowedRefs/ref-shape validation (that validation is pure Go
// string handling, already covered by keyorix's own unit tests, and is not
// under review here — this harness starts from `cl, err := e.client(ctx)`
// equivalent, i.e. takes a ready mirrorGCPIAMClient).
func mirrorGenerateUpstream(ctx context.Context, cl *mirrorGCPIAMClient, ref string) (string, error) {
	saName := "projects/-/serviceAccounts/" + ref
	prior, err := cl.mirrorListKeys(ctx, saName)
	if err != nil {
		return "", fmt.Errorf("gcp-service-account: list keys for %q: %w", ref, err)
	}
	if len(prior) >= mirrorGCPServiceAccountMaxKeys {
		victim := mirrorEvictableServiceAccountKey(prior)
		if err := cl.mirrorDeleteKey(ctx, victim); err != nil {
			return "", fmt.Errorf("gcp-service-account: free key slot for %q: %w", ref, err)
		}
		prior = mirrorRemoveKeyByName(prior, victim)
	}

	_, keyJSON, err := cl.mirrorCreateKey(ctx, saName)
	if err != nil {
		return "", fmt.Errorf("gcp-service-account: create key for %q: %w", ref, err)
	}
	if keyJSON == "" {
		return "", fmt.Errorf("gcp-service-account: create key for %q returned no key material", ref)
	}

	var undeleted []string
	var lastErr error
	for _, kn := range prior {
		if derr := cl.mirrorDeleteKey(ctx, kn.Name); derr != nil {
			undeleted = append(undeleted, kn.Name)
			lastErr = derr
		}
	}
	if len(undeleted) > 0 {
		return "", &mirrorPartialRotationError{
			Value: keyJSON,
			Err: fmt.Errorf("gcp-service-account: rotated %q but failed to delete prior key(s) %v (the old key is still live and must be removed manually): %w",
				ref, undeleted, lastErr),
		}
	}
	return keyJSON, nil
}
