// Package s3 contains small S3 operations using the AWS SDK v2. PQC posture:
// Go TLS may negotiate hybrid PQ key exchange with a capable HTTPS endpoint;
// the local Floci endpoint is plain HTTP.
package s3

import (
	"context"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/s3"
)

// Store is a small path-style S3 client suitable for a local emulator.
type Store struct{ client *sdk.Client }

// New builds a path-style S3 client from an explicitly supplied configuration.
func New(cfg aws.Config) *Store {
	return &Store{client: sdk.NewFromConfig(cfg, func(o *sdk.Options) { o.UsePathStyle = true })}
}

// CreateBucket creates a bucket in the configured endpoint.
func (s *Store) CreateBucket(ctx context.Context, bucket string) error {
	_, err := s.client.CreateBucket(ctx, &sdk.CreateBucketInput{Bucket: aws.String(bucket)})
	return err
}

// Put writes a small text object.
func (s *Store) Put(ctx context.Context, bucket, key, value string) error {
	_, err := s.client.PutObject(ctx, &sdk.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(key), Body: strings.NewReader(value)})
	return err
}

// Get reads a text object into memory. Use the SDK directly for large objects.
func (s *Store) Get(ctx context.Context, bucket, key string) (string, error) {
	out, err := s.client.GetObject(ctx, &sdk.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	if err != nil {
		return "", err
	}
	defer out.Body.Close()
	b, err := io.ReadAll(out.Body)
	return string(b), err
}

// Delete removes an object.
func (s *Store) Delete(ctx context.Context, bucket, key string) error {
	_, err := s.client.DeleteObject(ctx, &sdk.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	return err
}
