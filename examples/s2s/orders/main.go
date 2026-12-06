// Command orders sends a task to warehouse over mutually authenticated pqchan.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqchan"
)

func main() {
	if err := os.MkdirAll("keys", 0700); err != nil {
		log.Fatal(err)
	}
	kp, err := pqchan.LoadOrCreateIdentity("keys", "orders")
	if err != nil {
		log.Fatal(err)
	}
	trust, err := pqchan.TrustTOFU("keys/tofu-orders.json")
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pqchan.Dial(ctx, "localhost:7443", pqchan.Options{Identity: kp, Trust: trust})
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Send(struct {
		ID      int
		Payload string
	}{1, "shipment-77"}); err != nil {
		log.Fatal(err)
	}
	var reply struct {
		ID     int
		Result string
	}
	if err := conn.Recv(&reply); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("reply: %+v; handshake: %s\n", reply, conn.Info())
}
