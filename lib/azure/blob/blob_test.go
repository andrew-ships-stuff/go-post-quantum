package blob

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewLocalClientRejectsNonlocal(t *testing.T) {
	for _, endpoint := range []string{"", "https://127.0.0.1:10000/devstoreaccount1", "http://example.com/devstoreaccount1", "http://169.254.169.254/devstoreaccount1", "http://azurite.evil.test/devstoreaccount1", "http://azurite:10000/other", "http://user@azurite:10000/devstoreaccount1"} {
		if _, err := NewLocalClient(endpoint); err == nil {
			t.Errorf("accepted %q", endpoint)
		}
	}
}

func TestLocalTransportRejectsRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/", http.StatusFound)
	}))
	defer srv.Close()
	c := &http.Client{Transport: localTransport{base: http.DefaultTransport}}
	if _, err := c.Get(srv.URL); err == nil {
		t.Fatal("accepted redirect to external host")
	}
}
