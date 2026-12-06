// Command dynamodb demonstrates local table creation and put/get.
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/examples/aws/internal/local"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/dynamodb"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := local.Config(ctx)
	if err != nil {
		log.Fatal(err)
	}
	store := dynamodb.New(cfg)
	name := fmt.Sprintf("gopq-%d", time.Now().UnixNano())
	if err := store.CreateTable(ctx, name); err != nil {
		log.Fatal(err)
	}
	if err := store.Put(ctx, name, "1", "local DynamoDB"); err != nil {
		log.Fatal(err)
	}
	v, err := store.Get(ctx, name, "1")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(v)
}
