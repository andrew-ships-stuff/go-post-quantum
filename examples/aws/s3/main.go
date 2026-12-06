// Command s3 demonstrates local S3 put/get using the importable S3 package.
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/examples/aws/internal/local"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/s3"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := local.Config(ctx)
	if err != nil {
		log.Fatal(err)
	}
	store := s3.New(cfg)
	name := fmt.Sprintf("gopq-%d", time.Now().UnixNano())
	if err := store.CreateBucket(ctx, name); err != nil {
		log.Fatal(err)
	}
	if err := store.Put(ctx, name, "hello", "local S3"); err != nil {
		log.Fatal(err)
	}
	v, err := store.Get(ctx, name, "hello")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(v)
}
