// Command eventing demonstrates local SNS to SQS fanout through Floci.
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/examples/aws/internal/local"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/eventing"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cfg, err := local.Config(ctx)
	if err != nil {
		log.Fatal(err)
	}
	message := "local SNS to SQS fanout"
	got, err := eventing.Fanout(ctx, cfg, fmt.Sprintf("gopq-%d", time.Now().UnixNano()), message)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("eventing:", got)
	fmt.Println("transport: HTTP emulator; no TLS or PQ key exchange")
}
