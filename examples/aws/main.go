// Command aws-demo exercises AWS SDK v2 packages against Floci only.
// It never loads real credentials or sends requests to AWS.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/awsx"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/dynamodb"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/eventing"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/kms"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/s3"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/aws/secretsmanager"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

func main() {
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	if endpoint == "" {
		endpoint = "http://127.0.0.1:4566"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cfg, err := awsx.Config(ctx, endpoint)
	if err != nil {
		log.Fatal(err)
	}
	cfg.HTTPClient = awsx.NewHTTPClient(func(msg string) { fmt.Println("transport:", msg) })
	name := fmt.Sprintf("gopq-%d", time.Now().UnixNano())
	run := func(name string, f func() error) {
		if err := f(); err != nil {
			log.Fatalf("%s: %v", name, err)
		}
		fmt.Println(name, "OK")
	}
	run("s3", func() error {
		s := s3.New(cfg)
		if err := s.CreateBucket(ctx, name); err != nil {
			return err
		}
		if err := s.Put(ctx, name, "message", "hybrid TLS needs an HTTPS endpoint"); err != nil {
			return err
		}
		v, err := s.Get(ctx, name, "message")
		if err == nil {
			fmt.Println("s3:", v)
		}
		return err
	})
	run("kms", func() error {
		s := kms.New(cfg)
		id, err := s.CreateKey(ctx)
		if err != nil {
			return err
		}
		wrapped, ct, err := s.Seal(ctx, id, []byte("local envelope encryption"))
		if err != nil {
			return err
		}
		plain, err := s.Open(ctx, wrapped, ct)
		if err == nil {
			fmt.Println("kms:", string(plain))
		}
		return err
	})
	run("secretsmanager", func() error {
		s := secretsmanager.New(cfg)
		kp, err := pqsig.Generate(pqsig.DefaultSet())
		if err != nil {
			return err
		}
		pem, err := kp.MarshalPrivatePEM()
		if err != nil {
			return err
		}
		if err := s.Create(ctx, name, string(pem)); err != nil {
			return err
		}
		got, err := s.Get(ctx, name)
		if err != nil {
			return err
		}
		roundtrip, err := pqsig.LoadPrivatePEM([]byte(got))
		if err != nil {
			return err
		}
		fmt.Println("ML-DSA identity:", roundtrip.Public().Fingerprint())
		return nil
	})
	run("dynamodb", func() error {
		s := dynamodb.New(cfg)
		if err := s.CreateTable(ctx, name); err != nil {
			return err
		}
		if err := s.Put(ctx, name, "demo", "stored locally"); err != nil {
			return err
		}
		v, err := s.Get(ctx, name, "demo")
		if err == nil {
			fmt.Println("dynamodb:", v)
		}
		return err
	})
	run("sns-sqs", func() error {
		got, err := eventing.Fanout(ctx, cfg, name, "local fanout")
		if err == nil {
			fmt.Println("sns-sqs:", got)
		}
		return err
	})
}
