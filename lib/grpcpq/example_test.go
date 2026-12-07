// Runnable examples for pkg.go.dev. Each one demonstrates the canonical
// use of the package and its output is verified by `go test`.
package grpcpq_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/grpcpq"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
	"google.golang.org/grpc"
)

// ExamplePQInfo_String renders the per-RPC PQ summary the interceptors
// record; server handlers read it with PQInfoFromContext.
func ExamplePQInfo_String() {
	info := grpcpq.PQInfo{
		Group:       "X25519MLKEM768",
		GroupID:     0x11ec,
		PostQuantum: true,
		TLSVersion:  "TLS 1.3",
		CipherSuite: "TLS_AES_128_GCM_SHA256",
	}
	fmt.Println(info)
	// Output:
	// X25519MLKEM768 (0x11ec) pq=true over TLS 1.3/TLS_AES_128_GCM_SHA256
}

// ExamplePQInfoFromContext reports the honest answer for a context that
// carried no TLS handshake (e.g. an in-process transport): no PQ info rather
// than a fabricated value.
func ExamplePQInfoFromContext() {
	_, ok := grpcpq.PQInfoFromContext(context.Background())
	fmt.Println("PQ info present:", ok)
	// Output:
	// PQ info present: false
}

// ExampleServerTransportSecurity shows the server wiring. grpc-go inherits
// Go's crypto/tls defaults, so the post-quantum hybrid is offered on every
// TLS 1.3 connection with no gRPC-specific configuration — and nothing here
// could disable it. Compose the PQ-info and ML-DSA-auth interceptors with
// grpc.ChainUnaryInterceptor / grpc.ChainStreamInterceptor (the modern
// composition APIs).
func ExampleServerTransportSecurity() {
	cert, err := tlsq.SelfSigned([]string{"localhost"}, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	creds, err := grpcpq.ServerTransportSecurity(cert)
	if err != nil {
		log.Fatal(err)
	}
	srv := grpc.NewServer(
		grpc.Creds(creds),
		grpc.ChainUnaryInterceptor(
			grpcpq.PQInfoUnaryInterceptor(),
			// grpcpq.MLDSAAuthUnaryInterceptor(grpcpq.AuthOptions{
			// 	Trusted: trustedKeys, // from TrustedKeysFromDirectory("keys/trusted")
			// }),
		),
	)
	_ = srv // clients attach grpcpq.MLDSAAuthUnaryClientInterceptor(keyPair)
	fmt.Println("credentials type:", creds.Info().SecurityProtocol)
	// Output:
	// credentials type: tls
}
