package passkey

import (
	"crypto/sha256"
	"encoding/base64"

	"github.com/CrossTerra/beacon/internal/approval"
)

// ApprovalChallenge is the WebAuthn challenge for one approval. It is the SHA-256 of the canonical
// binding, so a different hash, order, origin, or nonce is a different assertion.
func ApprovalChallenge(origin, instance string, nonce []byte, hashes []string) ([]byte, error) {
	approved := make([]any, len(hashes))
	for i, h := range hashes {
		approved[i] = h
	}
	return hashChallenge(approval.Object{
		"v": int64(1), "kind": "approve", "origin": origin, "instance": instance,
		"nonce": base64.RawURLEncoding.EncodeToString(nonce), "approved": approved,
	})
}

// PermitRuleChallenge binds one frozen command permit and the command rule saved with it (DEC-112), so the
// rule the person reviewed is the rule saved.
func PermitRuleChallenge(origin, instance string, nonce []byte, hash string, rule approval.Object) ([]byte, error) {
	return hashChallenge(approval.Object{
		"v": int64(1), "kind": "approve_permit_rule", "origin": origin, "instance": instance,
		"nonce": base64.RawURLEncoding.EncodeToString(nonce), "approved": []any{hash}, "rule": rule,
	})
}

// ApproveAllChallenge binds the ordered frozen requests (possibly none) and one window grant.
func ApproveAllChallenge(origin, instance string, nonce []byte, hashes []string, window approval.WindowGrant) ([]byte, error) {
	approved := make([]any, len(hashes))
	for i, h := range hashes {
		approved[i] = h
	}
	return hashChallenge(approval.Object{
		"v": int64(1), "kind": "approve_all", "origin": origin, "instance": instance,
		"nonce": base64.RawURLEncoding.EncodeToString(nonce), "approved": approved, "window": window.Statement(),
	})
}

func hashChallenge(binding approval.Object) ([]byte, error) {
	b, err := approval.Canonical(binding)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// SettingsChallenge authorizes storing credentials for one configured binding, never an action.
func SettingsChallenge(origin, instance string, nonce []byte, service, provider, account, workspace string) ([]byte, error) {
	b, err := approval.Canonical(approval.Object{
		"v": int64(1), "kind": "settings", "origin": origin, "instance": instance,
		"nonce": base64.RawURLEncoding.EncodeToString(nonce), "service": service, "provider": provider,
		"account": account, "workspace": workspace,
	})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// SignInChallenge authenticates a browser session, not a write or settings change.
func SignInChallenge(origin, instance string, nonce []byte) ([]byte, error) {
	return hashChallenge(approval.Object{
		"v": int64(1), "kind": "sign_in", "origin": origin, "instance": instance,
		"nonce": base64.RawURLEncoding.EncodeToString(nonce),
	})
}
