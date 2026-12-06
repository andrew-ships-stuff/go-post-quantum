// Command certsign-demo issues a local ECDSA or ML-DSA-65 X.509 server certificate.
// Certificate signatures and negotiated TLS key exchange are distinct properties.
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
	algorithm := flag.String("algorithm", "ecdsa", "certificate signature: ecdsa or mldsa65")
	flag.Parse()
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		log.Fatal(err)
	}
	var caCert, caKey, serverCert, serverKey []byte
	var err error
	switch *algorithm {
	case "ecdsa":
		caCert, caKey, err = tlsq.CreateDemoCA(365 * 24 * time.Hour)
	case "mldsa65":
		caCert, caKey, err = tlsq.CreateMLDSACA(365 * 24 * time.Hour)
	default:
		log.Fatalf("unsupported algorithm %q (want ecdsa or mldsa65)", *algorithm)
	}
	if err != nil {
		log.Fatal(err)
	}
	if *algorithm == "mldsa65" {
		serverCert, serverKey, err = tlsq.SignMLDSAServerCertificate(caCert, caKey,
			[]string{*dns, "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, 90*24*time.Hour)
	} else {
		serverCert, serverKey, err = tlsq.SignServerCertificate(caCert, caKey,
			[]string{*dns, "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, 90*24*time.Hour)
	}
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
	fmt.Printf("TLS certificate: %s, public key %s; PQ key exchange must be verified per connection\n", leaf.SignatureAlgorithm, leaf.PublicKeyAlgorithm)
}
