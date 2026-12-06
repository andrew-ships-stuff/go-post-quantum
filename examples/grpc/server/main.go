// Command server serves the Greeter with hybrid TLS and per-RPC PQ inspection.
package main

import (
	"log"
	"net"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/grpcpq"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
	"google.golang.org/grpc"
)

func main() {
	cf, kf, _, err := tlsq.EnsureCertFiles("certs/grpc", []string{"localhost"}, []string{"127.0.0.1"}, 24*time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	cert, err := tlsq.LoadCert(cf, kf)
	if err != nil {
		log.Fatal(err)
	}
	creds, err := grpcpq.ServerTransportSecurity(cert)
	if err != nil {
		log.Fatal(err)
	}
	lis, err := net.Listen("tcp", ":9443")
	if err != nil {
		log.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(creds), grpc.ChainUnaryInterceptor(grpcpq.PQInfoUnaryInterceptor()), grpc.ChainStreamInterceptor(grpcpq.PQInfoStreamInterceptor()))
	grpcpq.RegisterGreeter(srv, grpcpq.NewGreeterServer(log.Default()))
	log.Fatal(srv.Serve(lis))
}
