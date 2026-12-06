// Package secretsmanager stores ML-DSA identity material using AWS SDK v2.
// PQC posture: ML-DSA keys are PQ, while Floci transport is plain HTTP.
package secretsmanager

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// Store holds small string secrets. Secure use requires a trusted transport.
type Store struct{ client *sdk.Client }

// New builds a Store from an explicitly supplied SDK configuration.
func New(cfg aws.Config) *Store { return &Store{client: sdk.NewFromConfig(cfg)} }

// Create creates a new secret with its initial value.
func (s *Store) Create(ctx context.Context, name, value string) error {
	_, err := s.client.CreateSecret(ctx, &sdk.CreateSecretInput{Name: aws.String(name), SecretString: aws.String(value)})
	return err
}

// Put creates a new version of an existing secret.
func (s *Store) Put(ctx context.Context, id, value string) error {
	_, err := s.client.PutSecretValue(ctx, &sdk.PutSecretValueInput{SecretId: aws.String(id), SecretString: aws.String(value)})
	return err
}

// Get reads the current string value of a secret.
func (s *Store) Get(ctx context.Context, id string) (string, error) {
	out, err := s.client.GetSecretValue(ctx, &sdk.GetSecretValueInput{SecretId: aws.String(id)})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.SecretString), nil
}
