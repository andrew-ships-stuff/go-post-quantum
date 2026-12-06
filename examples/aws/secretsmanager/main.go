// Command secretsmanager stores and reloads an ML-DSA private key locally.
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/examples/aws/internal/local"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/secretsmanager"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := local.Config(ctx)
	if err != nil {
		log.Fatal(err)
	}
	store := secretsmanager.New(cfg)
	kp, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		log.Fatal(err)
	}
	pem, err := kp.MarshalPrivatePEM()
	if err != nil {
		log.Fatal(err)
	}
	name := fmt.Sprintf("gopq-key-%d", time.Now().UnixNano())
	if err := store.Create(ctx, name, string(pem)); err != nil {
		log.Fatal(err)
	}
	value, err := store.Get(ctx, name)
	if err != nil {
		log.Fatal(err)
	}
	loaded, err := pqsig.LoadPrivatePEM([]byte(value))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("ML-DSA fingerprint:", loaded.Public().Fingerprint())
}
