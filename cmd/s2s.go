package cmd

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqchan"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

var s2sCmd = &cobra.Command{
	Use:   "s2s",
	Short: "Service-to-service post-quantum channels (pqchan)",
	Long: `Service-to-service communication secured with post-quantum cryptography,
built on lib/pqchan:

  Handshake:  ML-DSA mutual authentication (FIPS 204, context-bound
              signatures) + hybrid key exchange (ephemeral X25519 ECDH +
              ML-KEM-768 encapsulation, FIPS 203)
  Records:    AES-256-GCM with per-direction sequence-number binding
              (integrity, replay, and reordering protection)

` + "  gopq s2s demo" + ` runs both endpoints in one process (zero setup — the\nfastest way to see it work). ` + "gopq s2s serve/call" + ` run it across\nprocesses with on-disk identities.`,
}

// s2s message types shared by serve/call.
type s2sTask struct {
	ID      int    `json:"id"`
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

type s2sResult struct {
	ID          int       `json:"id"`
	Type        string    `json:"type"`
	Result      string    `json:"result"`
	ProcessedBy string    `json:"processed_by"`
	ProcessedAt time.Time `json:"processed_at"`
}

var (
	s2sAddr      string
	s2sName      string
	s2sKeysDir   string
	s2sTrustMode string
	s2sMessage   string
	s2sCount     int
)

var s2sServeCmd = &cobra.Command{
	Use:   "serve",
	Short: "Run a pqchan service endpoint (listens and processes tasks)",
	RunE: func(cmd *cobra.Command, args []string) error {
		opts, err := s2sOptions()
		if err != nil {
			return err
		}
		l, err := pqchan.Listen(s2sAddr, opts)
		if err != nil {
			return err
		}
		defer l.Close()
		fmt.Printf("pqchan service %q listening on %s\n", s2sName, l.Addr())
		fmt.Printf("identity: %s (fingerprint %s)\n",
			filepath.Join(s2sKeysDir, s2sName+".sig.key"), opts.Identity.Public().Fingerprint())
		fmt.Println("try: gopq s2s call --addr " + l.Addr().String() + " --message hello")

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		go func() {
			<-ctx.Done()
			l.Close()
		}()

		for {
			conn, err := l.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				fmt.Fprintf(os.Stderr, "accept: %v\n", err)
				continue
			}
			go handleS2SConn(cmd, conn, s2sName)
		}
	},
}

var s2sCallCmd = &cobra.Command{
	Use:   "call",
	Short: "Dial a pqchan service and exchange tasks",
	RunE: func(cmd *cobra.Command, args []string) error {
		opts, err := s2sOptions()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		conn, err := pqchan.Dial(ctx, s2sAddr, opts)
		if err != nil {
			return err
		}
		defer conn.Close()

		fmt.Printf("connected to %s\n\n", s2sAddr)
		fmt.Println(conn.Info().String())
		fmt.Println()

		for i := 1; i <= s2sCount; i++ {
			task := s2sTask{ID: i, Type: "compute", Payload: fmt.Sprintf("%s #%d", s2sMessage, i)}
			if err := conn.Send(task); err != nil {
				return fmt.Errorf("send task %d: %w", i, err)
			}
			var result s2sResult
			if err := conn.Recv(&result); err != nil {
				return fmt.Errorf("recv result %d: %w", i, err)
			}
			fmt.Printf("task %d → result: %q (from %s at %s)\n",
				result.ID, result.Result, result.ProcessedBy,
				result.ProcessedAt.Format(time.RFC3339))
		}
		return nil
	},
}

var s2sDemoCmd = &cobra.Command{
	Use:   "demo",
	Short: "Run a complete service-to-service PQ channel demo in one process",
	Long: `Spins up a pqchan server and client in this process over loopback with
fresh ML-DSA identities, performs the full post-quantum handshake, and
exchanges task/result messages — printing both endpoints' handshake
transcripts so you can see exactly what happened:

  • mutual ML-DSA-65 authentication (FIPS 204)
  • hybrid X25519 + ML-KEM-768 key exchange (FIPS 203)
  • AES-256-GCM record protection with sequence binding
  • matching transcript hashes proving both sides derived the same keys`,
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()

		// Fresh identities for both endpoints.
		serverKP, err := pqsig.Generate(pqsig.DefaultSet())
		if err != nil {
			return err
		}
		clientKP, err := pqsig.Generate(pqsig.DefaultSet())
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "server identity: %s\n", serverKP.Public().Fingerprint())
		fmt.Fprintf(out, "client identity: %s\n\n", clientKP.Public().Fingerprint())

		// Mutual explicit trust (in a real deployment these keys would be
		// distributed out-of-band or pinned via TOFU — see lib/pqchan).
		logger := log.New(os.Stdout, "demo: ", log.Lmsgprefix)
		serverOpts := pqchan.Options{
			Identity: serverKP,
			Trust:    pqchan.TrustKeys(clientKP.Public()),
			Logger:   logger,
		}
		clientOpts := pqchan.Options{
			Identity: clientKP,
			Trust:    pqchan.TrustKeys(serverKP.Public()),
			Logger:   logger,
		}

		l, err := pqchan.Listen("127.0.0.1:0", serverOpts)
		if err != nil {
			return err
		}
		defer l.Close()

		var wg sync.WaitGroup
		var serverConn *pqchan.Conn
		var serverErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			serverConn, serverErr = l.Accept()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		clientConn, err := pqchan.Dial(ctx, l.Addr().String(), clientOpts)
		if err != nil {
			return err
		}
		defer clientConn.Close()
		wg.Wait()
		if serverErr != nil {
			return serverErr
		}
		defer serverConn.Close()

		fmt.Fprint(out, "=== client handshake ===\n")
		fmt.Fprintln(out, clientConn.Info().String())
		fmt.Fprint(out, "\n=== server handshake ===\n")
		fmt.Fprintln(out, serverConn.Info().String())

		if clientConn.Info().TranscriptHash != serverConn.Info().TranscriptHash {
			return fmt.Errorf("transcript hashes differ — bug!")
		}
		fmt.Fprintf(out, "\n✓ transcript hashes match: %s\n\n", clientConn.Info().TranscriptHash)

		// Exchange a few task/result messages.
		messages := []string{"invoice-42", "shipment-77", "audit-log-9"}
		for _, payload := range messages {
			task := s2sTask{ID: int(time.Now().UnixNano()), Type: "compute", Payload: payload}
			if err := clientConn.Send(task); err != nil {
				return err
			}
			var result s2sResult
			if err := serverConn.Recv(&result); err != nil {
				return err
			}
			// Echo it back with processing metadata.
			result.ID = task.ID
			result.Type = "result"
			result.Result = "processed: " + task.Payload
			result.ProcessedBy = "warehouse-demo"
			result.ProcessedAt = time.Now()
			if err := serverConn.Send(result); err != nil {
				return err
			}
			var echoed s2sResult
			if err := clientConn.Recv(&echoed); err != nil {
				return err
			}
			fmt.Fprintf(out, "  %q → %q (by %s)\n", echoed.Result, echoed.Result, echoed.ProcessedBy)
		}

		fmt.Fprintln(out, "\n✓ demo complete — the channel above is secured against quantum computers:")
		fmt.Fprintln(out, "  key exchange: ML-KEM-768 (harvest-now-decrypt-later resistant) + X25519 (hybrid)")
		fmt.Fprintln(out, "  auth:         ML-DSA-65 mutual signatures, context-bound to pqchan")
		fmt.Fprintln(out, "  records:      AES-256-GCM, sequence-bound per direction")
		return nil
	},
}

// s2sOptions builds pqchan Options from the serve/call flags.
func s2sOptions() (pqchan.Options, error) {
	if err := os.MkdirAll(s2sKeysDir, 0o700); err != nil {
		return pqchan.Options{}, fmt.Errorf("create keys dir: %w", err)
	}
	identityPath := filepath.Join(s2sKeysDir, s2sName+".sig.key")

	data, err := os.ReadFile(identityPath)
	var kp *pqsig.KeyPair
	switch {
	case err == nil:
		kp, err = pqsig.LoadPrivatePEM(data)
		if err != nil {
			return pqchan.Options{}, fmt.Errorf("load identity %s: %w", identityPath, err)
		}
	default:
		if !os.IsNotExist(err) {
			return pqchan.Options{}, err
		}
		kp, err = pqsig.Generate(pqsig.DefaultSet())
		if err != nil {
			return pqchan.Options{}, err
		}
		privPEM, err := kp.MarshalPrivatePEM()
		if err != nil {
			return pqchan.Options{}, err
		}
		if err := os.WriteFile(identityPath, privPEM, 0o600); err != nil {
			return pqchan.Options{}, err
		}
		pubPEM, err := kp.MarshalPublicPEM()
		if err != nil {
			return pqchan.Options{}, err
		}
		pubPath := filepath.Join(s2sKeysDir, s2sName+".sig.pub")
		if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
			return pqchan.Options{}, err
		}
		fmt.Printf("generated identity %s → %s (%s)\n", s2sName, identityPath, kp.Public().Fingerprint())
	}

	var trust *pqchan.TrustSet
	switch s2sTrustMode {
	case "keys":
		trust, err = pqchan.TrustFromFiles(filepath.Join(s2sKeysDir, "*.peer.pub"))
		if err != nil {
			return pqchan.Options{}, err
		}
	case "tofu":
		trust, err = pqchan.TrustTOFU(filepath.Join(s2sKeysDir, "tofu-"+s2sName+".json"))
		if err != nil {
			return pqchan.Options{}, err
		}
	default:
		return pqchan.Options{}, fmt.Errorf("unknown trust mode %q (want keys or tofu)", s2sTrustMode)
	}

	return pqchan.Options{
		Identity: kp,
		Trust:    trust,
		Logger:   log.New(os.Stdout, "pqchan: ", log.LstdFlags|log.Lmsgprefix),
	}, nil
}

func handleS2SConn(cmd *cobra.Command, conn *pqchan.Conn, name string) {
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "\nconnection from %s (peer identity %s)\n",
		conn.RemoteAddr(), conn.Info().RemoteIdentityFingerprint)
	fmt.Fprintln(out, conn.Info().String())

	for {
		var task s2sTask
		if err := conn.Recv(&task); err != nil {
			fmt.Fprintf(out, "connection closed: %v\n", err)
			conn.Close()
			return
		}
		fmt.Fprintf(out, "task %d: %q\n", task.ID, task.Payload)
		result := s2sResult{
			ID:          task.ID,
			Type:        "result",
			Result:      "processed: " + task.Payload,
			ProcessedBy: name,
			ProcessedAt: time.Now(),
		}
		if err := conn.Send(result); err != nil {
			fmt.Fprintf(out, "send failed: %v\n", err)
			conn.Close()
			return
		}
	}
}

func init() {
	serveFlags := func(c *cobra.Command) {
		c.Flags().StringVar(&s2sAddr, "addr", ":7443", "listen address (serve) or server address (call)")
		c.Flags().StringVar(&s2sName, "name", "service", "identity name (keys/<name>.sig.key)")
		c.Flags().StringVar(&s2sKeysDir, "keys-dir", "keys", "directory for identities and trust data")
		c.Flags().StringVar(&s2sTrustMode, "trust-mode", "tofu", "peer trust mode: tofu (pin on first use) or keys (allowlist in keys-dir)")
	}
	serveFlags(s2sServeCmd)
	serveFlags(s2sCallCmd)
	s2sCallCmd.Flags().StringVar(&s2sMessage, "message", "hello quantum", "payload to send")
	s2sCallCmd.Flags().IntVar(&s2sCount, "count", 3, "number of task/result exchanges")

	s2sCmd.AddCommand(s2sServeCmd, s2sCallCmd, s2sDemoCmd)
}
