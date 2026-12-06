// Command peers runs either side of a mutually authenticated pqchan exchange.
// Both peers use the same code and persisted ML-DSA identities; role is chosen
// at runtime. The first connection pins the remote identity with TOFU.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqchan"
)

func main() {
	name := flag.String("name", "alice", "local identity name")
	listen := flag.String("listen", "", "address to listen on")
	dial := flag.String("dial", "", "address to dial")
	flag.Parse()
	if (*listen == "") == (*dial == "") {
		log.Fatal("set exactly one of -listen or -dial")
	}
	kp, err := pqchan.LoadOrCreateIdentity("keys", *name)
	if err != nil {
		log.Fatal(err)
	}
	trust, err := pqchan.TrustTOFU("keys/tofu-" + *name + ".json")
	if err != nil {
		log.Fatal(err)
	}
	opts := pqchan.Options{Identity: kp, Trust: trust}
	if *listen != "" {
		l, err := pqchan.Listen(*listen, opts)
		if err != nil {
			log.Fatal(err)
		}
		defer l.Close()
		fmt.Printf("%s listening on %s (identity %s)\n", *name, l.Addr(), kp.Public().Fingerprint())
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		defer c.Close()
		var msg struct{ From, Text string }
		if err := c.Recv(&msg); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("received from %s: %s\n", msg.From, msg.Text)
		if err := c.Send(struct{ From, Text string }{*name, "ack: " + msg.Text}); err != nil {
			log.Fatal(err)
		}
		fmt.Println(c.Info())
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := pqchan.Dial(ctx, *dial, opts)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	if err := c.Send(struct{ From, Text string }{*name, "hello from peer"}); err != nil {
		log.Fatal(err)
	}
	var reply struct{ From, Text string }
	if err := c.Recv(&reply); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("received from %s: %s\n%s\n", reply.From, reply.Text, c.Info())
}
