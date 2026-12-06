// Command rest runs the reusable REST scaffold with a local certificate.
package main

import (
	"log"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/restapi"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

func main() {
	cf, kf, _, err := tlsq.EnsureCertFiles("certs/rest", []string{"localhost"}, []string{"127.0.0.1"}, 24*time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	cert, err := tlsq.LoadCert(cf, kf)
	if err != nil {
		log.Fatal(err)
	}
	srv, err := restapi.NewServer(restapi.Options{Addr: ":8443", Cert: cert, StrictTLS13: true})
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(srv.ListenAndServe())
}
