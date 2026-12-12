package cmd

import (
	"crypto/tls"
	"fmt"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

var tlsConfigCmd = &cobra.Command{
	Use:   "tlsconfig",
	Short: "Print the quantum-safe TLS configuration guide",
	Long:  "Explains and prints the TLS configuration rules for post-quantum safety in Go, with copy-pasteable code.",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println(tlsq.Notice())
		fmt.Printf("This machine: %s\n\n", runtime.Version())

		fmt.Println(`═══════════════════════════════════════════════════════════════════════════
 THE RULES (Go 1.24+; even simpler in Go 1.27+)
═══════════════════════════════════════════════════════════════════════════

1. Use Go 1.24 or newer. Go 1.24 shipped the finalized X25519MLKEM768
   hybrid post-quantum key exchange (replacing the Go 1.23 experimental
   X25519Kyber768Draft00, curve ID 0x6399) and enabled it by default for
   TLS 1.3. Go 1.27 adds crypto/mldsa signatures, the public
   ConnectionState.CurveID field, and the standalone MLKEM1024 group.

2. Leave tls.Config.CurvePreferences unset for Go's defaults.

   nil (unset)  → Go's defaults apply, INCLUDING X25519MLKEM768. ✓
   explicit []  → your list replaces the defaults; if it names only
                  classical curves you have silently disabled PQ. ✗

   The widely-cited Go 1.23-era advice "set CurvePreferences to an empty
   slice" still works today (len==0 falls back to defaults), but leaving
   the field unset is clearer and future-proof.

3. TLS 1.3 is where PQ lives. The hybrid groups are TLS 1.3 mechanisms
   (RFC 8446 key shares). TLS 1.2 connections still work, with classical
   key exchange. Keep MinVersion at TLS 1.2 for compatibility, or set
   MinVersion=MaxVersion=TLS 1.3 to require a PQ-capable handshake. To
   require an actual PQ group, also reject classical groups after negotiation.

4. Inspect what happened. Go 1.27 exposes the negotiated group directly:

       connState.CurveID   // e.g. tls.X25519MLKEM768 (4588 / 0x11ec)

   (Go 1.23–1.26 needed reflection into the unexported
   "testingOnlyCurveID" field — the trick from Gil Adda's article. Still
   works, but no longer necessary.)

5. Kill switch: GODEBUG=tlsmlkem=0 disables the hybrid group process-wide
   (for debugging interoperability issues). GODEBUG=tlssecpmlkem=0
   disables the NIST-curve hybrids only.

═══════════════════════════════════════════════════════════════════════════
 RECOMMENDED SERVER CONFIGURATION
═══════════════════════════════════════════════════════════════════════════

	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// CurvePreferences: intentionally UNSET → defaults include
		// X25519MLKEM768 (hybrid ML-KEM-768 + X25519) for TLS 1.3.
	}

	srv := &http.Server{
		Addr:      ":443",
		Handler:   mux,
		TLSConfig: cfg,
	}
	log.Fatal(srv.ListenAndServeTLS(certFile, keyFile))

STRICT VARIANT (require a negotiated PQ group):

	cfg := tlsq.StrictServerConfig(cert)
	// Its VerifyConnection callback rejects classical negotiated groups.

WRONG (disables post-quantum key exchange):

	cfg := &tls.Config{
		CurvePreferences: []tls.CurveID{
			tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519,
		},
	}

═══════════════════════════════════════════════════════════════════════════
 KNOWN GROUP IDS (Go 1.27)
═══════════════════════════════════════════════════════════════════════════`)
		groups := []tlsq.Group{
			{ID: tls.CurveP256}, {ID: tls.CurveP384}, {ID: tls.CurveP521},
			{ID: 29}, // X25519
			{ID: tls.X25519MLKEM768}, {ID: tls.SecP256r1MLKEM768},
			{ID: tls.SecP384r1MLKEM1024}, {ID: tls.MLKEM1024},
			{ID: 0x6399}, // historical draft
		}
		fmt.Printf("  %-24s %-8s %-6s %s\n", "GROUP", "ID", "PQ?", "CONSTRUCTION")
		for _, g := range groups {
			info := tlsq.GroupInfo(g.ID)
			pq := "no"
			if info.PostQuantum {
				pq = "YES"
			}
			fmt.Printf("  %-24s 0x%-6x %-6s %s\n", info.Name, uint16(info.ID), pq, info.Description)
		}
		fmt.Println()
		fmt.Println("Try it live:  gopq check cloudflare.com")
		fmt.Println("This repo:    lib/tlsq (ServerConfig, StrictServerConfig, Inspect)")
	},
}
