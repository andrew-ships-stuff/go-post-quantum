// Command gcs-demo exercises the official Cloud Storage SDK against a local
// emulator only. No GCP credentials are loaded or required.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/gcp/gcs"
)

func main() {
	endpoint := os.Getenv("GCS_EMULATOR_URL")
	if endpoint == "" {
		endpoint = "http://127.0.0.1:4443"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, err := gcs.NewLocalClient(ctx, endpoint)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	bucket := fmt.Sprintf("gopq-%d", time.Now().UnixNano())
	got, err := gcs.RoundTrip(ctx, client, bucket, "message", "local GCS object")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("GCS object:", got)
	fmt.Println("transport: HTTP emulator; no TLS or PQ key exchange")
}
