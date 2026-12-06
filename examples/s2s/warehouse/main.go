// Command warehouse accepts mutually authenticated pqchan task messages.
package main

import (
	"fmt"
	"log"
	"os"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqchan"
)

func main() {
	if err := os.MkdirAll("keys", 0700); err != nil {
		log.Fatal(err)
	}
	kp, err := pqchan.LoadOrCreateIdentity("keys", "warehouse")
	if err != nil {
		log.Fatal(err)
	}
	trust, err := pqchan.TrustTOFU("keys/tofu-warehouse.json")
	if err != nil {
		log.Fatal(err)
	}
	l, err := pqchan.Listen(":7443", pqchan.Options{Identity: kp, Trust: trust})
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	fmt.Println("warehouse identity:", kp.Public().Fingerprint())
	for {
		conn, err := l.Accept()
		if err != nil {
			log.Print(err)
			continue
		}
		go func() {
			defer conn.Close()
			for {
				var task struct {
					ID      int
					Payload string
				}
				if err := conn.Recv(&task); err != nil {
					return
				}
				if err := conn.Send(struct {
					ID     int
					Result string
				}{task.ID, "processed: " + task.Payload}); err != nil {
					return
				}
			}
		}()
	}
}
