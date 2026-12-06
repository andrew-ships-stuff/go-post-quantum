// Package local configures examples against a local AWS emulator only.
package local

import (
	"context"
	"os"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/awsx"
	"github.com/aws/aws-sdk-go-v2/aws"
)

func Config(ctx context.Context) (aws.Config, error) {
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	if endpoint == "" {
		endpoint = "http://127.0.0.1:4566"
	}
	return awsx.Config(ctx, endpoint)
}
