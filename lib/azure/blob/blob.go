// Package blob demonstrates the official Azure Blob SDK against Azurite only.
package blob

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
)

const account = "devstoreaccount1"

// Azurite's published development key. It is public test data, not a secret.
const developmentKey = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

// NewLocalClient accepts only loopback or the Compose hostname "azurite".
// Outbound requests are guarded too, so redirects cannot reach real Azure.
func NewLocalClient(endpoint string) (*azblob.Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.Path != "/"+account || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !localHost(u.Hostname()) {
		return nil, fmt.Errorf("blob: expected a local Azurite HTTP endpoint ending in /%s", account)
	}
	credential, err := azblob.NewSharedKeyCredential(account, developmentKey)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	options := &azblob.ClientOptions{}
	options.Transport = &http.Client{Transport: localTransport{base: transport}}
	options.InsecureAllowCredentialWithHTTP = true // Azurite only; endpoint and transport are local-only.
	return azblob.NewClientWithSharedKeyCredential(endpoint, credential, options)
}

func localHost(host string) bool {
	host = strings.ToLower(host)
	ip := net.ParseIP(host)
	return host == "localhost" || host == "azurite" || (ip != nil && ip.IsLoopback())
}

type localTransport struct{ base http.RoundTripper }

func (t localTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "http" || !localHost(r.URL.Hostname()) {
		return nil, fmt.Errorf("blob: outbound request is not to local Azurite")
	}
	return t.base.RoundTrip(r)
}

// RoundTrip creates a container, writes a blob, and reads it back.
func RoundTrip(ctx context.Context, client *azblob.Client, container, name, message string) (string, error) {
	if _, err := client.CreateContainer(ctx, container, nil); err != nil {
		return "", fmt.Errorf("create container: %w", err)
	}
	if _, err := client.UploadBuffer(ctx, container, name, []byte(message), nil); err != nil {
		return "", fmt.Errorf("upload blob: %w", err)
	}
	response, err := client.DownloadStream(ctx, container, name, nil)
	if err != nil {
		return "", fmt.Errorf("download blob: %w", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	return string(data), err
}
