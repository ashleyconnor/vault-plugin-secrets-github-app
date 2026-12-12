package github

import "testing"

func TestVerifySignature(t *testing.T) {
	secret, body := []byte("It's a Secret to Everybody"), []byte("Hello, World!")
	// Test vector from GitHub's "Validating webhook deliveries" docs.
	const want = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
	if got := Sign(secret, body); got != want {
		t.Fatalf("Sign = %s, want %s", got, want)
	}
	if err := VerifySignature(secret, body, want); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	for _, bad := range []string{"", "sha256=", "sha1=757107ea", want[:len(want)-1] + "0", "sha256=zz"} {
		if VerifySignature(secret, body, bad) == nil {
			t.Errorf("accepted bad signature %q", bad)
		}
	}
	if VerifySignature(nil, body, want) == nil {
		t.Error("an empty secret must never verify")
	}
}
