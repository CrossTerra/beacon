package passkey

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestSignInChallengeStatement(t *testing.T) {
	const origin, instance = "https://host.tail.ts.net", "fixture-instance"
	got, err := SignInChallenge(origin, instance, []byte("nonce"))
	want := sha256.Sum256([]byte(`{"instance":"fixture-instance","kind":"sign_in","nonce":"bm9uY2U","origin":"https://host.tail.ts.net","v":1}`))
	if err != nil || !bytes.Equal(got, want[:]) {
		t.Fatalf("wrong sign-in statement: %x, %v", got, err)
	}
}
