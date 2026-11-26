package ntlmssp

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"testing"
)

func TestPortAuthServerOracle(t *testing.T) {
	previous := rand.Reader
	rand.Reader = bytes.NewReader([]byte{1, 35, 69, 103, 137, 171, 205, 239})
	t.Cleanup(func() { rand.Reader = previous })

	keys := NewMemoryCredentials()
	keys.Add("TEST-LOCAL", "alice", "lab-SMBv2-password")
	ctx := context.Background()
	key, err := keys.LookupNTOWFv2(ctx, "TEST-LOCAL", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(NTOWFv2("lab-SMBv2-password", "alıce", "TEST-LOCAL"), key) {
		t.Fatal("expected the published alice response key for the dotless-i spelling")
	}
	negotiate := make([]byte, 40)
	copy(negotiate, ntlmSignature[:])
	negotiate[8] = 1
	authenticator := NewServer(keys, "TEST")()
	result, err := authenticator.Accept(ctx, negotiate)
	if err != nil {
		t.Fatal(err)
	}
	rand.Reader = bytes.NewReader([]byte{17, 34, 51, 68, 85, 102, 119, 136})
	final, err := authenticator.Accept(ctx,
		buildAuthenticateClient(t, "lab-SMBv2-password", "alice", "TEST-LOCAL",
			[8]byte{1, 35, 69, 103, 137, 171, 205, 239}))
	if err != nil {
		t.Fatal(err)
	}
	if final.Identity == nil || final.Identity.Username != "alice" || final.Identity.Domain != "TEST-LOCAL" ||
		len(final.SessionKey) != 16 {
		t.Fatal("unexpected authentication result")
	}
	fmt.Printf("response-key %x\nserver-challenge %x\nserver-final %x\n", key, result.OutputToken, final.OutputToken)
}
