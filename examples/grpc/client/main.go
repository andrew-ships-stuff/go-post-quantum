// Command client calls the Greeter and requires a post-quantum TLS group.
package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"time"

	greeterv1 "github.com/andrew-ships-stuff/go-post-quantum/gen/greeter/v1"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/grpcpq"
	"google.golang.org/grpc"
)

func main() {
	pem, err := os.ReadFile("certs/grpc/server.crt")
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatal("invalid certificate")
	}
	creds, err := grpcpq.ClientTransportSecurity("localhost", roots)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := grpc.NewClient("localhost:9443", grpc.WithTransportCredentials(creds))
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := greeterv1.NewGreeterClient(conn).SayHello(ctx, &greeterv1.HelloRequest{Name: "Go"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s; group=%s; post_quantum=%t\n", out.GetMessage(), out.GetPq().GetGroup(), out.GetPq().GetPostQuantum())
	if !out.GetPq().GetPostQuantum() {
		log.Fatal("server did not report a PQ group")
	}
}
