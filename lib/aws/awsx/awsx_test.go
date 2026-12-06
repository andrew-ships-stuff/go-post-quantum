package awsx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConfigLocalOnly(t *testing.T) {
	for _, endpoint := range []string{"https://amazonaws.com", "http://169.254.169.254", "https://example.test", ""} {
		if _, err := Config(context.Background(), endpoint); err == nil {
			t.Errorf("accepted %q", endpoint)
		}
	}
	if _, err := Config(context.Background(), "http://127.0.0.1:4566"); err != nil {
		t.Fatal(err)
	}
}
func TestHTTPReportsNoTLS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	var report string
	c := NewHTTPClient(func(s string) { report = s })
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(report, "no TLS") {
		t.Fatalf("report=%q", report)
	}
}

func TestHTTPRejectsNonlocalRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/", http.StatusFound)
	}))
	defer srv.Close()
	_, err := NewHTTPClient(nil).Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "not local") {
		t.Fatalf("wanted local-only redirect rejection, got %v", err)
	}
}
