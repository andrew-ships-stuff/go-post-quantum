// Command azure-blob-demo uses a local Azurite emulator, never a real account.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/azure/blob"
)

func main() {
	endpoint := os.Getenv("AZURITE_BLOB_URL")
	if endpoint == "" {
		endpoint = "http://127.0.0.1:10000/devstoreaccount1"
	}
	client, err := blob.NewLocalClient(endpoint)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	container := fmt.Sprintf("gopq-%d", time.Now().UnixNano())
	got, err := blob.RoundTrip(ctx, client, container, "message", "local Azure blob")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Azure blob:", got)
	fmt.Println("transport: HTTP emulator; no TLS or PQ key exchange")
}
