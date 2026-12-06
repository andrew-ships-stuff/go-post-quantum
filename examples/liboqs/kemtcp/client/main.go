//go:build liboqs

// Command client demonstrates an unauthenticated liboqs KEM over local TCP.
package main

import (
	"crypto/sha256"
	"fmt"
	"log"
	"net"
	"os"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/oqsx"
)

func main() {
	addr := os.Getenv("OQS_ADDR")
	if addr == "" {
		addr = "127.0.0.1:17443"
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	ss, err := oqsx.Client(c, "ML-KEM-768")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("shared secret SHA-256: %x\n", sha256.Sum256(ss))
}
