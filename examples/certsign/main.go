// Command certsign-demo issues a local classical X.509 server certificate.
// The certificate is for TLS identity; the negotiated group determines PQ KEX.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

func main() {
	dir := flag.String("dir", "certs/signed-demo", "output directory (keep private)")
	dns := flag.String("dns", "demo-gopq.gopq-demo.svc", "Kubernetes Service DNS SAN")
	flag.Parse()
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		log.Fatal(err)
	}
	caCert, caKey, err := tlsq.CreateDemoCA(365 * 24 * time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	serverCert, serverKey, err := tlsq.SignServerCertificate(caCert, caKey,
		[]string{*dns, "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, 90*24*time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{"ca.crt", caCert, 0o644}, {"ca.key", caKey, 0o600}, {"server.crt", serverCert, 0o644}, {"server.key", serverKey, 0o600}} {
		if err := os.WriteFile(filepath.Join(*dir, f.name), f.data, f.mode); err != nil {
			log.Fatal(err)
		}
	}
	block, _ := pem.Decode(serverCert)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: *dns}); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("signed server certificate for %s; verified against local CA\n", *dns)
	fmt.Printf("files: %s/{ca.crt,ca.key,server.crt,server.key}\n", *dir)
	fmt.Println("TLS identity: ECDSA P-256 X.509; PQ key exchange must be verified per connection")
}
