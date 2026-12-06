// Package kms demonstrates envelope encryption with AWS KMS data keys.
// PQC posture: KMS key algorithms here are classical; TLS group depends on
// endpoint capability. Floci is HTTP and has no PQ transport.
package kms

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// Store demonstrates envelope encryption with KMS-generated data keys.
type Store struct{ client *sdk.Client }

// New builds a Store from an explicitly supplied SDK configuration.
func New(cfg aws.Config) *Store { return &Store{client: sdk.NewFromConfig(cfg)} }

// CreateKey creates a local KMS key for the example.
func (s *Store) CreateKey(ctx context.Context) (string, error) {
	out, err := s.client.CreateKey(ctx, &sdk.CreateKeyInput{})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.KeyMetadata.KeyId), nil
}

// Seal returns an encrypted data key and AES-GCM ciphertext; callers must
// retain both. A fresh nonce is generated per operation.
func (s *Store) Seal(ctx context.Context, keyID string, plain []byte) ([]byte, []byte, error) {
	out, err := s.client.GenerateDataKey(ctx, &sdk.GenerateDataKeyInput{KeyId: aws.String(keyID), KeySpec: types.DataKeySpecAes256})
	if err != nil {
		return nil, nil, err
	}
	defer clear(out.Plaintext)
	block, err := aes.NewCipher(out.Plaintext)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return out.CiphertextBlob, aead.Seal(nonce, nonce, plain, nil), nil
}

// Open unwraps the data key with KMS and authenticates the AES-GCM ciphertext.
func (s *Store) Open(ctx context.Context, wrapped, ciphertext []byte) ([]byte, error) {
	out, err := s.client.Decrypt(ctx, &sdk.DecryptInput{CiphertextBlob: wrapped})
	if err != nil {
		return nil, err
	}
	defer clear(out.Plaintext)
	block, err := aes.NewCipher(out.Plaintext)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	n := aead.NonceSize()
	if len(ciphertext) < n {
		return nil, fmt.Errorf("kms: ciphertext too short")
	}
	return aead.Open(nil, ciphertext[:n], ciphertext[n:], nil)
}
