//go:build liboqs

// Command server demonstrates an unauthenticated liboqs KEM over local TCP.
package main

import (
	"crypto/sha256"
	"fmt"
	"log"
	"net"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/oqsx"
)

func main() {
	l, err := net.Listen("tcp", ":17443")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	fmt.Println("liboqs", oqsx.Version(), "listening", l.Addr())
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer c.Close()
			ss, err := oqsx.Server(c, "ML-KEM-768")
			if err != nil {
				log.Print(err)
				return
			}
			fmt.Printf("shared secret SHA-256: %x\n", sha256.Sum256(ss))
		}()
	}
}
