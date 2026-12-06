// Package gcs provides a small Cloud Storage example around the official Go SDK.
// The client is restricted to a local emulator so examples cannot contact a
// real GCP project by accident.
package gcs

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"cloud.google.com/go/storage"
	"google.golang.org/api/option"
)

// NewLocalClient creates an unauthenticated client for a loopback endpoint or
// the gcs Compose service. The emulator uses HTTP and provides no PQ transport.
func NewLocalClient(ctx context.Context, endpoint string) (*storage.Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, fmt.Errorf("gcs: expected a local HTTP emulator endpoint")
	}
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	if host != "localhost" && host != "gcs" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("gcs: endpoint is not local")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: localTransport{base: transport}}
	return storage.NewClient(ctx, option.WithEndpoint(endpoint+"/storage/v1/"), option.WithoutAuthentication(), option.WithHTTPClient(client), storage.WithJSONReads())
}

type localTransport struct{ base http.RoundTripper }

func (t localTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	host := strings.ToLower(r.URL.Hostname())
	ip := net.ParseIP(host)
	if r.URL.Scheme != "http" || (host != "localhost" && host != "gcs" && (ip == nil || !ip.IsLoopback())) {
		return nil, fmt.Errorf("gcs: outbound request is not to the local HTTP emulator")
	}
	return t.base.RoundTrip(r)
}

// RoundTrip creates a bucket, writes one object, and reads it back. The
// project ID is an emulator-only placeholder.
func RoundTrip(ctx context.Context, client *storage.Client, bucket, object, message string) (string, error) {
	b := client.Bucket(bucket)
	if err := b.Create(ctx, "local-demo", nil); err != nil {
		return "", fmt.Errorf("create bucket: %w", err)
	}
	w := b.Object(object).NewWriter(ctx)
	if _, err := io.WriteString(w, message); err != nil {
		_ = w.Close()
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("write object: %w", err)
	}
	r, err := b.Object(object).NewReader(ctx)
	if err != nil {
		return "", fmt.Errorf("read object: %w", err)
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	return string(data), err
}
