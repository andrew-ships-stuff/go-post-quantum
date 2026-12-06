// Package awsx builds AWS SDK clients restricted to a local endpoint. Floci
// uses HTTP by default; it provides functional SDK examples, not PQ TLS.
package awsx

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

// Config accepts only loopback or the Compose emulator hostnames. It uses
// static demo credentials and does not load user profiles or environment
// endpoint overrides.
func Config(ctx context.Context, endpoint string) (aws.Config, error) {
	if endpoint == "" {
		return aws.Config{}, fmt.Errorf("awsx: local endpoint is required")
	}
	if err := ctx.Err(); err != nil {
		return aws.Config{}, err
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return aws.Config{}, fmt.Errorf("awsx: invalid endpoint %q", endpoint)
	}
	if !isLocalHost(u.Hostname()) {
		return aws.Config{}, fmt.Errorf("awsx: endpoint %q is not local", endpoint)
	}
	return aws.Config{
		Region:       "us-east-1",
		Credentials:  aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider("test", "test", "")),
		BaseEndpoint: aws.String(endpoint),
		HTTPClient:   NewHTTPClient(nil),
	}, nil
}

func isLocalHost(host string) bool {
	host = strings.ToLower(host)
	ip := net.ParseIP(host)
	return host == "localhost" || host == "localstack" || host == "floci" || (ip != nil && ip.IsLoopback())
}

// NewHTTPClient reports the negotiated group for HTTPS responses. HTTP
// responses are explicitly reported as unprotected by TLS.
func NewHTTPClient(report func(string)) *http.Client {
	if report == nil {
		report = func(string) {}
	}
	base := http.DefaultTransport
	if t, ok := base.(*http.Transport); ok {
		base = t.Clone()
	}
	return &http.Client{Transport: reportTransport{base: base, report: report}}
}

type reportTransport struct {
	base   http.RoundTripper
	report func(string)
}

func (t reportTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !isLocalHost(r.URL.Hostname()) {
		return nil, fmt.Errorf("awsx: outbound request to %q is not local", r.URL.Hostname())
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.TLS == nil {
		t.report("HTTP: no TLS or PQ transport")
	} else {
		i := tlsq.Inspect(resp.TLS)
		t.report(fmt.Sprintf("TLS group: %s (PQ: %t)", i.Group.Name, i.Group.PostQuantum))
	}
	return resp, nil
}
