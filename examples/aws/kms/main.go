// Command kms demonstrates local KMS envelope encryption.
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/examples/aws/internal/local"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/kms"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := local.Config(ctx)
	if err != nil {
		log.Fatal(err)
	}
	store := kms.New(cfg)
	id, err := store.CreateKey(ctx)
	if err != nil {
		log.Fatal(err)
	}
	wrapped, ct, err := store.Seal(ctx, id, []byte("local envelope encryption"))
	if err != nil {
		log.Fatal(err)
	}
	v, err := store.Open(ctx, wrapped, ct)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(v))
}
