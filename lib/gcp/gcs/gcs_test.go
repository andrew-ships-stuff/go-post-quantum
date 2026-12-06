package gcs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewLocalClientRejectsNonlocal(t *testing.T) {
	for _, endpoint := range []string{"", "https://storage.googleapis.com", "http://metadata.google.internal", "http://169.254.169.254", "http://gcs.evil.test", "http://user@gcs:4443"} {
		c, err := NewLocalClient(context.Background(), endpoint)
		if err == nil {
			c.Close()
			t.Errorf("accepted %q", endpoint)
		}
	}
}

func TestLocalTransportRejectsRedirectToExternalHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://storage.googleapis.com/", http.StatusFound)
	}))
	defer srv.Close()
	c := &http.Client{Transport: localTransport{base: http.DefaultTransport}}
	if _, err := c.Get(srv.URL); err == nil {
		t.Fatal("accepted redirect to external host")
	}
}
