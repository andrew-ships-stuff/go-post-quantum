// Package cmd implements the `gopq` command-line interface: a one-stop
// post-quantum toolkit for building, inspecting, and benchmarking quantum-
// safe Go services (REST, gRPC, and service-to-service channels).
package cmd

import (
	"fmt"
	"os"
	"runtime"

	"github.com/spf13/cobra"
)

// Version is the CLI version. Release builds inject it from the git tag via
// -ldflags (scripts/release.sh and the Release workflow do this); untagged
// development builds honestly report "dev". The git tag is the single source
// of truth for the module's semver — never hardcode a released version here.
var Version = "dev"

// Commit and Date are build metadata injected at release time
// (-X .../cmd.Commit=<short-sha> -X .../cmd.Date=<utc-timestamp>).
var (
	Commit = "none"
	Date   = "unknown"
)

var rootCmd = &cobra.Command{
	Use:   "gopq",
	Short: "Post-quantum toolkit for Go services",
	Long: `gopq — the post-quantum toolkit for Go services.

This CLI is the interactive companion to the go-post-quantum library. It
demonstrates and exercises post-quantum cryptography (PQC) built on the Go
standard library:

  • ML-KEM-768/1024 (FIPS 203, formerly Kyber)  — post-quantum key encapsulation
  • ML-DSA-44/65/87 (FIPS 204, formerly Dilithium) — post-quantum signatures
  • X25519MLKEM768 — the hybrid key exchange TLS 1.3 negotiates automatically
    in Go 1.24+ (and the standalone MLKEM1024 group in Go 1.27+)
  • HPKE (RFC 9180) — standardized public-key encryption; X-Wing hybrid
    (MLKEM768-X25519) is the default suite

Command tour:

  gopq keys gen         Generate ML-KEM and ML-DSA key material (PEM files)
  gopq kem demo         Run a full ML-KEM encapsulation/decapsulation round trip
  gopq kem hybrid       Run the X25519 + ML-KEM-768 hybrid exchange (as TLS uses)
  gopq hpke demo        Seal/open a message with HPKE (RFC 9180), X-Wing default
  gopq sig demo         Sign and verify a message with ML-DSA
  gopq check HOST       Probe any TLS server and report its key exchange group
  gopq tlsconfig        Print the quantum-safe TLS configuration guide
  gopq bench            Benchmark PQ vs classical primitives on this machine

  gopq rest serve       Run a quantum-safe REST API (TLS 1.3 + hybrid PQ)
  gopq rest call        Call it and inspect the negotiated post-quantum group
  gopq grpc serve       Run a quantum-safe gRPC service
  gopq grpc call        Call it (optional ML-DSA request authentication)
  gopq s2s demo         Service-to-service PQ channel: full in-process demo
  gopq s2s serve/call   Run the service-to-service channel across processes

Everything under lib/ is an importable Go package — see
docs/Library-Guide.md for library usage examples.

Repository: https://github.com/andrew-ships-stuff/go-post-quantum`,
	Version:       Version,
	SilenceUsage:  true,
	SilenceErrors: true,
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.AddCommand(
		keysCmd,
		kemCmd,
		hpkeCmd,
		sigCmd,
		checkCmd,
		tlsConfigCmd,
		benchCmd,
		restCmd,
		grpcCmd,
		s2sCmd,
		versionCmd,
	)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Show version and environment details",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("gopq %s\n", Version)
		fmt.Printf("commit %s, built %s\n", Commit, Date)
		fmt.Printf("go %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
		fmt.Println()
		fmt.Println("Post-quantum support in this Go toolchain:")
		fmt.Println("  crypto/mlkem  ML-KEM-768/1024 (FIPS 203)     ✓ stdlib")
		fmt.Println("  crypto/mldsa  ML-DSA-44/65/87 (FIPS 204)     ✓ stdlib (Go 1.27+)")
		fmt.Println("  crypto/tls    X25519MLKEM768 hybrid group    ✓ automatic (Go 1.24+)")
		fmt.Println("  crypto/tls    MLKEM1024 standalone group     ✓ (Go 1.27+)")
		fmt.Println("  crypto/hpke   HPKE (RFC 9180)                ✓ stdlib")
	},
}
