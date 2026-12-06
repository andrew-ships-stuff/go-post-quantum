package cmd

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"

	greeterv1 "github.com/andrew-ships-stuff/go-post-quantum/gen/greeter/v1"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/grpcpq"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

var grpcCmd = &cobra.Command{
	Use:   "grpc",
	Short: "Quantum-safe gRPC service (TLS 1.3 + X25519MLKEM768, optional ML-DSA auth)",
}

var (
	grpcAddr      string
	grpcCertDir   string
	grpcAuth      bool
	grpcTrustAny  bool
	grpcTrustDirs string
)

var grpcServeCmd = &cobra.Command{
	Use:   "serve",
	Short: "Run the quantum-safe gRPC Greeter service",
	Long: `Starts a gRPC server over TLS with Go's quantum-safe defaults:

  • grpc-go uses crypto/tls under the hood, so TLS 1.3 connections
    automatically negotiate X25519MLKEM768 (hybrid ML-KEM-768 + X25519).
  • Per-RPC PQ info (negotiated group, cipher suite) is extracted from the
    TLS connection state and returned inside every reply.
  • Optional --auth adds ML-DSA (FIPS 204) request authentication: callers
    sign timestamp||nonce||method with their identity key and present it in
    x-pq-* metadata; the server verifies against --trusted-keys (a directory
    of *.pub PEM files) or, in explicit demo mode, --trust-any.

Try it:

  gopq grpc serve --addr :9443
  gopq grpc call --addr localhost:9443 --name Ada
  gopq grpc call --addr localhost:9443 --stream`,
	RunE: func(cmd *cobra.Command, args []string) error {
		certFile, keyFile, created, err := tlsq.EnsureCertFiles(grpcCertDir,
			[]string{"localhost", "*.localhost"}, []string{"127.0.0.1", "::1"}, 90*24*time.Hour)
		if err != nil {
			return err
		}
		if created {
			fmt.Printf("bootstrapped self-signed certificate in %s/\n", grpcCertDir)
		}
		cert, err := tlsq.LoadCert(certFile, keyFile)
		if err != nil {
			return err
		}
		creds, err := grpcpq.ServerTransportSecurity(cert)
		if err != nil {
			return err
		}

		logger := log.New(os.Stdout, "grpc-server: ", log.LstdFlags|log.Lmsgprefix)
		interceptors := []grpc.UnaryServerInterceptor{grpcpq.PQInfoUnaryInterceptor()}
		streamInterceptors := []grpc.StreamServerInterceptor{grpcpq.PQInfoStreamInterceptor()}

		if grpcAuth {
			var trusted []pqsig.PublicKey
			if grpcTrustDirs != "" {
				trusted, err = grpcpq.TrustedKeysFromDirectory(grpcTrustDirs)
				if err != nil {
					return err
				}
				if len(trusted) == 0 {
					return fmt.Errorf("--trusted-keys %s contains no *.pub files", grpcTrustDirs)
				}
				fmt.Printf("trust allowlist: %d caller key(s) from %s\n", len(trusted), grpcTrustDirs)
			}
			if len(trusted) == 0 && !grpcTrustAny {
				return fmt.Errorf("--auth requires either --trusted-keys DIR or --trust-any (demo mode; do NOT use in production)")
			}
			authOpts := grpcpq.AuthOptions{Trusted: trusted, AllowAny: grpcTrustAny, Logger: logger}
			interceptors = append(interceptors, grpcpq.MLDSAAuthUnaryInterceptor(authOpts))
			streamInterceptors = append(streamInterceptors, grpcpq.MLDSAAuthStreamInterceptor(authOpts))
			if grpcTrustAny {
				fmt.Println("WARNING: --trust-any accepts any caller with a valid ML-DSA signature (demo mode)")
			}
		}

		server := grpcpq.NewGreeterServer(logger)
		srvOpts := []grpc.ServerOption{grpc.Creds(creds)}
		if len(interceptors) > 0 {
			srvOpts = append(srvOpts, grpc.ChainUnaryInterceptor(interceptors...))
		}
		if len(streamInterceptors) > 0 {
			srvOpts = append(srvOpts, grpc.ChainStreamInterceptor(streamInterceptors...))
		}
		srv := grpc.NewServer(srvOpts...)
		grpcpq.RegisterGreeter(srv, server)

		lis, err := net.Listen("tcp", grpcAddr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", grpcAddr, err)
		}

		fmt.Println()
		fmt.Println(tlsq.Notice())
		fmt.Printf("gRPC serving on %s (TLS, quantum-safe defaults)\n", grpcAddr)
		fmt.Printf("try: gopq grpc call --addr %s --name Ada\n\n", lis.Addr())

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Serve(lis) }()
		select {
		case err := <-errCh:
			return err
		case <-ctx.Done():
			fmt.Println("\nshutting down...")
			stopped := make(chan struct{})
			go func() { srv.GracefulStop(); close(stopped) }()
			select {
			case <-stopped:
			case <-time.After(5 * time.Second):
				srv.Stop()
			}
			return nil
		}
	},
}

var (
	grpcCallAddr     string
	grpcCallName     string
	grpcCallStream   bool
	grpcCallAuth     bool
	grpcCallIdentity string
	grpcCallCertDir  string
)

var grpcCallCmd = &cobra.Command{
	Use:   "call",
	Short: "Call the gRPC Greeter service and report the PQ handshake",
	Long: `Dials the gRPC server using Go's quantum-safe TLS defaults (X25519MLKEM768
offered automatically) and prints the negotiated group carried by the RPC.

With --auth, the call is signed with an ML-DSA identity (created on first
use in the cert dir) and presented via x-pq-* metadata; the server must
trust that key (--trusted-keys) or run in --trust-any demo mode.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Trust the server's self-signed cert if present (demo bootstrap);
		// otherwise fall back to the system pool.
		var pool *x509.CertPool
		certFile := filepath.Join(grpcCallCertDir, "server.crt")
		if data, err := os.ReadFile(certFile); err == nil {
			pool = x509.NewCertPool()
			pool.AppendCertsFromPEM(data)
		}

		creds, err := grpcpq.ClientTransportSecurity("localhost", pool)
		if err != nil {
			return err
		}

		var dialOpts []grpc.DialOption
		if grpcCallAuth {
			kp, err := loadOrCreateIdentity(filepath.Join(grpcCallCertDir, "grpc-client.sig.key"), "ML-DSA-65")
			if err != nil {
				return err
			}
			fmt.Printf("client ML-DSA identity: %s\n", kp.Public().Fingerprint())
			dialOpts = append(dialOpts,
				grpc.WithChainUnaryInterceptor(grpcpq.MLDSAAuthUnaryClientInterceptor(kp)),
				grpc.WithChainStreamInterceptor(grpcpq.MLDSAAuthStreamClientInterceptor(kp)),
			)
		}

		conn, err := grpc.NewClient(grpcCallAddr,
			append([]grpc.DialOption{grpc.WithTransportCredentials(creds)}, dialOpts...)...)
		if err != nil {
			return fmt.Errorf("dial %s: %w", grpcCallAddr, err)
		}
		defer conn.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		client := greeterv1.NewGreeterClient(conn)

		if grpcCallStream {
			stream, err := client.StreamGreetings(ctx, &greeterv1.HelloRequest{Name: grpcCallName})
			if err != nil {
				return err
			}
			for {
				reply, err := stream.Recv()
				if err == io.EOF {
					break
				}
				if err != nil {
					return err
				}
				printGRPCCall(cmd.OutOrStdout(), reply)
			}
			return nil
		}

		reply, err := client.SayHello(ctx, &greeterv1.HelloRequest{Name: grpcCallName})
		if err != nil {
			return err
		}
		printGRPCCall(cmd.OutOrStdout(), reply)
		return nil
	},
}

func printGRPCCall(w io.Writer, reply *greeterv1.HelloReply) {
	fmt.Fprintf(w, "reply: %s\n", reply.GetMessage())
	if pq := reply.GetPq(); pq != nil {
		mark := " "
		if pq.GetPostQuantum() {
			mark = "✓"
		}
		fmt.Fprintf(w, "  key exchange:  %s (0x%x) %s\n", pq.GetGroup(), pq.GetGroupId(), mark)
		fmt.Fprintf(w, "  cipher suite:  %s\n", pq.GetCipherSuite())
		fmt.Fprintf(w, "  TLS version:   %s\n", pq.GetTlsVersion())
		fmt.Fprintf(w, "  post-quantum:  %t\n", pq.GetPostQuantum())
	} else {
		fmt.Fprintln(w, "  (server did not report PQ info)")
	}
}

func init() {
	grpcServeCmd.Flags().StringVar(&grpcAddr, "addr", ":9443", "listen address")
	grpcServeCmd.Flags().StringVar(&grpcCertDir, "cert-dir", "certs", "directory for TLS certificate")
	grpcServeCmd.Flags().BoolVar(&grpcAuth, "auth", false, "require ML-DSA signed request authentication")
	grpcServeCmd.Flags().StringVar(&grpcTrustDirs, "trusted-keys", "", "directory of *.pub PEM caller keys (allowlist)")
	grpcServeCmd.Flags().BoolVar(&grpcTrustAny, "trust-any", false, "accept any valid ML-DSA signature (DEMO ONLY)")

	grpcCallCmd.Flags().StringVar(&grpcCallAddr, "addr", "localhost:9443", "server address")
	grpcCallCmd.Flags().StringVar(&grpcCallName, "name", "Ada", "name to greet")
	grpcCallCmd.Flags().BoolVar(&grpcCallStream, "stream", false, "use the StreamGreetings streaming RPC")
	grpcCallCmd.Flags().BoolVar(&grpcCallAuth, "auth", false, "sign the request with an ML-DSA identity")
	grpcCallCmd.Flags().StringVar(&grpcCallCertDir, "cert-dir", "certs", "directory holding server.crt and client identity")

	grpcCmd.AddCommand(grpcServeCmd, grpcCallCmd)
}
