// Command tlsinspect modernizes the Go 1.23 PQ web server example.
// Go 1.27 exposes ConnectionState.CurveID directly; reflection is obsolete.
// X25519MLKEM768 (0x11ec) replaced the old X25519Kyber768 draft (0x6399).
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

func main() {
	addr := flag.String("addr", ":8443", "listen address")
	flag.Parse()
	certFile, keyFile, _, err := tlsq.EnsureCertFiles("certs/tlsinspect", []string{"localhost"}, []string{"127.0.0.1"}, 24*time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	cert, err := tlsq.LoadCert(certFile, keyFile)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *addr, TLSConfig: tlsq.StrictServerConfig(cert), ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := tlsq.Inspect(r.TLS)
		fmt.Fprintf(w, "TLS: %s\nGroup: %s (PQ: %t)\nCipher: %s\n", info.Version, info.Group.Name, info.Group.PostQuantum, info.CipherSuite)
	})}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
