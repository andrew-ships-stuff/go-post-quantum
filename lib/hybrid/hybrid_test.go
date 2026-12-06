package hybrid_test

import (
	"bytes"
	"testing"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hybrid"
)

func TestHybridExchange(t *testing.T) {
	initiator, err := hybrid.NewInitiator()
	if err != nil {
		t.Fatal(err)
	}
	pk := initiator.Public()
	if len(pk.MLKEM) != hybrid.MLKEM768PublicSize {
		t.Errorf("ML-KEM public key size %d, want %d", len(pk.MLKEM), hybrid.MLKEM768PublicSize)
	}

	share, serverSecret, err := hybrid.NewResponder().Handle(pk)
	if err != nil {
		t.Fatal(err)
	}
	if len(share.Ciphertext) != hybrid.MLKEM768CiphertextSize {
		t.Errorf("ciphertext size %d, want %d", len(share.Ciphertext), hybrid.MLKEM768CiphertextSize)
	}
	if len(serverSecret) != hybrid.SecretSize {
		t.Errorf("secret size %d, want %d", len(serverSecret), hybrid.SecretSize)
	}

	clientSecret, err := initiator.Finish(share)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(clientSecret, serverSecret) {
		t.Fatal("hybrid secrets differ between initiator and responder")
	}
}

func TestHybridKeyShareSerialization(t *testing.T) {
	initiator, err := hybrid.NewInitiator()
	if err != nil {
		t.Fatal(err)
	}
	share, _, err := hybrid.NewResponder().Handle(initiator.Public())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := hybrid.ParseKeyShare(share.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.X25519 != share.X25519 || !bytes.Equal(parsed.Ciphertext, share.Ciphertext) {
		t.Fatal("key share serialization round trip failed")
	}
}

func TestChannelKeyDerivation(t *testing.T) {
	initiator, err := hybrid.NewInitiator()
	if err != nil {
		t.Fatal(err)
	}
	share, secret, err := hybrid.NewResponder().Handle(initiator.Public())
	if err != nil {
		t.Fatal(err)
	}
	clientSecret, err := initiator.Finish(share)
	if err != nil {
		t.Fatal(err)
	}
	c2s1, s2c1, err := hybrid.DeriveChannelKeys(clientSecret, "test/v1")
	if err != nil {
		t.Fatal(err)
	}
	c2s2, s2c2, err := hybrid.DeriveChannelKeys(secret, "test/v1")
	if err != nil {
		t.Fatal(err)
	}
	// Same secret + context must yield identical AEADs; directions differ.
	nonce := make([]byte, c2s1.NonceSize())
	ct1 := c2s1.Seal(nil, nonce, []byte("ping"), nil)
	ct2 := c2s2.Seal(nil, nonce, []byte("ping"), nil)
	if !bytes.Equal(ct1, ct2) {
		t.Error("derived client-to-server keys differ for the same secret")
	}
	ct3 := s2c1.Seal(nil, nonce, []byte("ping"), nil)
	ct5 := s2c2.Seal(nil, nonce, []byte("ping"), nil)
	if !bytes.Equal(ct3, ct5) {
		t.Error("server-to-client keys differ for equal secrets")
	}
	if bytes.Equal(ct1, ct3) {
		t.Error("direction-separated keys produced identical output (should differ)")
	}
	// Wrong context must differ.
	c2sOther, _, err := hybrid.DeriveChannelKeys(clientSecret, "other/v1")
	if err != nil {
		t.Fatal(err)
	}
	ct4 := c2sOther.Seal(nil, nonce, []byte("ping"), nil)
	if bytes.Equal(ct1, ct4) {
		t.Error("context not bound into derived keys")
	}
}
