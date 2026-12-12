package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/restapi"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

var restCmd = &cobra.Command{
	Use:   "rest",
	Short: "REST API demonstrating post-quantum capable TLS",
}

var (
	restAddr    string
	restCertDir string
	restStrict  bool
	restNoSign  bool
)

var restServeCmd = &cobra.Command{
	Use:   "serve",
	Short: "Run the REST API demo server",
	Long: `Starts an HTTPS server with Go's post-quantum capable TLS defaults:

  • TLS 1.3 clients can negotiate X25519MLKEM768 (hybrid ML-KEM-768
    + X25519). Use --strict-tls13 to reject classical key exchange.
  • CurvePreferences is unset, so Go offers its default PQ groups.
  • A self-signed certificate is bootstrapped into the cert dir on first run.
  • An ML-DSA-65 identity is bootstrapped for /echo response signing.

Every request logs (and returns in X-PQ-* headers) the negotiated group, so
you can watch post-quantum negotiation happen live.

Try it:

  gopq rest serve --addr :8443
  # in another terminal (modern browsers & Go/curl-with-BoringSSL clients
  # negotiate the PQ group; stock curl on this machine may not):
  gopq rest call --url https://localhost:8443/pqinfo --insecure
  gopq check localhost:8443 --insecure --require-pq`,
	RunE: func(cmd *cobra.Command, args []string) error {
		certFile, keyFile, created, err := tlsq.EnsureCertFiles(restCertDir,
			[]string{"localhost"}, []string{"127.0.0.1", "::1"}, 90*24*time.Hour)
		if err != nil {
			return err
		}
		if created {
			fmt.Printf("bootstrapped self-signed certificate in %s/\n", restCertDir)
		}
		cert, err := tlsq.LoadCert(certFile, keyFile)
		if err != nil {
			return err
		}

		opts := restapi.Options{
			Addr:        restAddr,
			Cert:        cert,
			StrictTLS13: restStrict,
		}
		if !restNoSign {
			kp, err := loadOrCreateIdentity(filepath.Join(restCertDir, "rest-identity.sig.key"), "ML-DSA-65")
			if err != nil {
				return err
			}
			opts.Identity = kp
			fmt.Printf("ML-DSA identity: %s (fingerprint %s)\n",
				filepath.Join(restCertDir, "rest-identity.sig.key"), kp.Public().Fingerprint())
		}

		srv, err := restapi.NewServer(opts)
		if err != nil {
			return err
		}

		fmt.Println()
		fmt.Println(tlsq.Notice())
		fmt.Printf("Serving on %s — try:\n", restAddr)
		fmt.Printf("  curl -k https://localhost%s/            (adjust port if changed)\n", restAddr)
		fmt.Printf("  gopq rest call --url https://localhost%s/pqinfo --insecure\n", restAddr)
		fmt.Printf("  gopq check localhost%s --insecure\n", restAddr)
		fmt.Println()

		// Graceful shutdown on SIGINT/SIGTERM.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		errCh := make(chan error, 1)
		go func() { errCh <- srv.ListenAndServe() }()
		select {
		case err := <-errCh:
			return err
		case <-ctx.Done():
			fmt.Println("\nshutting down...")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return srv.Shutdown(shutdownCtx)
		}
	},
}

var (
	restCallURL      string
	restCallInsecure bool
	restCallMessage  string
)

var restCallCmd = &cobra.Command{
	Use:   "call",
	Short: "Call a PQ-secured REST endpoint and inspect the handshake",
	Long: `Performs an HTTPS request using Go's quantum-safe defaults and reports:

  • the negotiated TLS version, cipher suite, and key exchange group
    (read from the X-PQ-* response headers and /pqinfo body)
  • whether the connection is post-quantum
  • for POST /echo: verifies the ML-DSA response signature`,
	RunE: func(cmd *cobra.Command, args []string) error {
		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: tlsq.ClientConfig("", nil, restCallInsecure),
				// CurvePreferences intentionally unset → PQ groups offered.
			},
			Timeout: 10 * time.Second,
		}

		if restCallMessage != "" {
			return callEcho(client, restCallMessage)
		}

		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, restCallURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("request failed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("REST endpoint returned %s", resp.Status)
		}

		printPQHeaders(resp)
		var info restapi.PQInfoResponse
		if err := json.NewDecoder(resp.Body).Decode(&info); err == nil {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(info)
		}
		return nil
	},
}

func callEcho(client *http.Client, message string) error {
	body := restapi.EchoRequest{Message: message}
	data, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		restCallURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("REST endpoint returned %s", resp.Status)
	}

	printPQHeaders(resp)
	var echo restapi.EchoResponse
	if err := json.NewDecoder(resp.Body).Decode(&echo); err != nil {
		return err
	}
	out, _ := json.MarshalIndent(echo, "", "  ")
	fmt.Println(string(out))

	if echo.Signed {
		fp, err := restapi.VerifyEchoSignature(&echo)
		if err != nil {
			return fmt.Errorf("signature verification FAILED: %w", err)
		}
		fmt.Printf("\n✓ ML-DSA signature verified (%s)\n", echo.SignatureAlgorithm)
		fmt.Printf("  signing key fingerprint: %s\n", fp)
		fmt.Printf("  (the key traveled with the response for demo convenience — in\n")
		fmt.Printf("   production, pin or distribute server identities out-of-band)\n")
	} else {
		fmt.Println("\n(response not signed — start the server without --no-sign)")
	}
	return nil
}

func printPQHeaders(resp *http.Response) {
	group := resp.Header.Get("X-PQ-Group")
	if group == "" {
		return
	}
	fmt.Printf("— connection to %s —\n", resp.Request.URL.Host)
	fmt.Printf("  negotiated group:   %s (%s)\n", group, resp.Header.Get("X-PQ-Group-ID"))
	fmt.Printf("  post-quantum:       %s\n", resp.Header.Get("X-PQ-Post-Quantum"))
	fmt.Printf("  cipher suite:       %s\n", resp.Header.Get("X-PQ-Cipher-Suite"))
	fmt.Println()
}

func loadOrCreateIdentity(path, set string) (*pqsig.KeyPair, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return pqsig.LoadPrivatePEM(data)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	params, err := pqsig.ParseSet(set)
	if err != nil {
		return nil, err
	}
	kp, err := pqsig.Generate(params)
	if err != nil {
		return nil, err
	}
	privPEM, err := kp.MarshalPrivatePEM()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, privPEM, 0o600); err != nil {
		return nil, err
	}
	fmt.Printf("generated ML-DSA identity → %s\n", path)
	return kp, nil
}

func init() {
	restServeCmd.Flags().StringVar(&restAddr, "addr", ":8443", "listen address")
	restServeCmd.Flags().StringVar(&restCertDir, "cert-dir", "certs", "directory for TLS cert + identity")
	restServeCmd.Flags().BoolVar(&restStrict, "strict-tls13", false, "require TLS 1.3 and a PQ negotiated group")
	restServeCmd.Flags().BoolVar(&restNoSign, "no-sign", false, "disable ML-DSA response signing on /echo")

	restCallCmd.Flags().StringVar(&restCallURL, "url", "https://localhost:8443/pqinfo", "endpoint URL")
	restCallCmd.Flags().BoolVar(&restCallInsecure, "insecure", false, "skip certificate verification (self-signed demos)")
	restCallCmd.Flags().StringVar(&restCallMessage, "message", "", "POST this message to /echo (with ML-DSA signature verification)")

	restCmd.AddCommand(restServeCmd, restCallCmd)
}
