package cmd

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

var checkCmd = &cobra.Command{
	Use:   "check TARGET",
	Short: "Probe a TLS server and report its key exchange group (PQ or not)",
	Long: `Connect to a TLS server using Go's default configuration — which offers
the X25519MLKEM768 post-quantum hybrid on TLS 1.3 — and report what was
negotiated.

TARGET can be a URL (https://host[:port][/path]) or host[:port] (default
port 443).

Examples:

  # Probe Cloudflare (known to support post-quantum key exchange):
  gopq check https://cloudflare.com

  # Probe your local quantum-safe REST server:
  gopq check localhost:8443 --insecure

  # Verify a locally issued certificate and require PQ key exchange:
  gopq check localhost:8443 --ca-file certs/signed-demo/ca.crt --require-pq

  # Show the classical fallback as well (client offers only classical groups):
  gopq check cloudflare.com --classical

  # CI-style: fail (exit 2) if the server did not negotiate a PQ group:
  gopq check staging.example.com --require-pq

Exit codes: 0 = connected, 1 = connection error, 2 = connected but
--require-pq was not satisfied.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) != 1 {
			return fmt.Errorf("provide exactly one TARGET (host[:port] or URL)")
		}
		host, port, err := parseTarget(args[0])
		if err != nil {
			return err
		}
		address := net.JoinHostPort(host, port)

		if checkCAFile != "" && checkInsecure {
			return fmt.Errorf("--ca-file and --insecure cannot be combined")
		}
		var roots *x509.CertPool
		if checkCAFile != "" {
			roots, err = tlsq.LoadCertPool(checkCAFile)
			if err != nil {
				return err
			}
		}
		info, err := probeTLS(address, checkTimeout, roots, checkInsecure, false)
		if err != nil {
			return err
		}
		printProbeResult(address, info)

		if checkClassical {
			fmt.Println("\nClassical-only client (CurvePreferences set explicitly — what NOT to do in production):")
			classical, err := probeTLS(address, checkTimeout, roots, checkInsecure, true)
			if err != nil {
				fmt.Printf("  probe failed: %v\n", err)
			} else {
				printProbeResult("  ", classical)
				fmt.Println("  ↑ same server, but a client that disables the PQ groups gets a classical group.")
				fmt.Println("    Servers must keep CurvePreferences unset so PQ stays available.")
			}
		}

		if checkRequirePQ && !info.PostQuantum {
			fmt.Fprintf(os.Stderr, "\n--require-pq: server negotiated %s, which is NOT post-quantum\n", info.Group)
			os.Exit(2)
		}
		return nil
	},
}

var (
	checkInsecure  bool
	checkClassical bool
	checkRequirePQ bool
	checkTimeout   time.Duration
	checkJSON      bool
	checkCAFile    string
)

type probeResult struct {
	Address       string `json:"address"`
	Version       string `json:"tls_version"`
	CipherSuite   string `json:"cipher_suite"`
	Group         string `json:"group"`
	GroupID       uint16 `json:"group_id"`
	GroupHex      string `json:"group_hex"`
	Description   string `json:"group_description"`
	PostQuantum   bool   `json:"post_quantum"`
	Fingerprint   string `json:"peer_cert_fingerprint,omitempty"`
	CertVerified  bool   `json:"certificate_verified"`
	CertSignature string `json:"leaf_certificate_signature,omitempty"`
	CertPublicKey string `json:"leaf_public_key,omitempty"`
	LatencyMS     int64  `json:"handshake_latency_ms"`
}

func probeTLS(address string, timeout time.Duration, roots *x509.CertPool, insecure, classicalOnly bool) (*probeResult, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.Dial("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	defer conn.Close()

	host, _, _ := net.SplitHostPort(address)
	cfg := tlsq.ClientConfig(host, roots, insecure)
	if classicalOnly {
		// Deliberately WRONG configuration, for demonstration only:
		// setting CurvePreferences overrides Go's defaults and removes the
		// post-quantum hybrid groups from the offer.
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519}
	}
	tc := tls.Client(conn, cfg)
	start := time.Now()
	if err := tc.Handshake(); err != nil {
		return nil, fmt.Errorf("TLS handshake with %s: %w", address, err)
	}
	latency := time.Since(start)

	cs := tc.ConnectionState()
	group := tlsq.GroupInfo(cs.CurveID)
	res := &probeResult{
		Address:      address,
		Version:      tlsq.VersionName(cs.Version),
		CipherSuite:  tls.CipherSuiteName(cs.CipherSuite),
		Group:        group.Name,
		GroupID:      uint16(group.ID),
		GroupHex:     fmt.Sprintf("0x%04x", uint16(group.ID)),
		Description:  group.Description,
		PostQuantum:  group.PostQuantum,
		LatencyMS:    latency.Milliseconds(),
		CertVerified: len(cs.VerifiedChains) > 0,
	}
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		res.Fingerprint = tlsq.FingerprintSHA256(leaf.Raw)
		res.CertSignature = leaf.SignatureAlgorithm.String()
		res.CertPublicKey = leaf.PublicKeyAlgorithm.String()
	}
	return res, nil
}

func printProbeResult(address string, r *probeResult) {
	if checkJSON {
		out, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(out))
		return
	}
	pqMark := " "
	if r.PostQuantum {
		pqMark = "✓"
	}
	fmt.Printf("%s\n", address)
	fmt.Printf("  TLS version:       %s\n", r.Version)
	fmt.Printf("  Cipher suite:      %s\n", r.CipherSuite)
	fmt.Printf("  Key exchange:      %s (%s, %d) %s\n", r.Group, r.GroupHex, r.GroupID, pqMark)
	fmt.Printf("  Construction:      %s\n", r.Description)
	fmt.Printf("  Post-quantum:      %t\n", r.PostQuantum)
	if r.Fingerprint != "" {
		fmt.Printf("  Cert fingerprint:  %s\n", r.Fingerprint)
		fmt.Printf("  Leaf signature:    %s\n", r.CertSignature)
		fmt.Printf("  Leaf public key:   %s\n", r.CertPublicKey)
		fmt.Printf("  Cert verified:     %t\n", r.CertVerified)
	}
	fmt.Printf("  Handshake:         %d ms\n", r.LatencyMS)
	if r.PostQuantum {
		if r.CertVerified {
			fmt.Println("  → verified peer identity and PQ key exchange protect this TLS connection")
		} else {
			fmt.Println("  → PQ key exchange negotiated; peer certificate was not verified")
		}
	} else if r.Version == "TLS 1.3" {
		fmt.Println("  → TLS 1.3 but classical key exchange: the server or client disabled the PQ groups.")
		fmt.Println("    Server-side fix: leave tls.Config.CurvePreferences unset (see `gopq tlsconfig`).")
	} else {
		fmt.Println("  → pre-TLS 1.3: post-quantum hybrid groups require TLS 1.3.")
	}
}

func parseTarget(target string) (host, port string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", fmt.Errorf("empty target")
	}
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil {
			return "", "", fmt.Errorf("parse URL: %w", err)
		}
		host = u.Hostname()
		port = u.Port()
		if port == "" {
			if u.Scheme == "http" {
				port = "80"
			} else {
				port = "443"
			}
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			return "", "", fmt.Errorf("unsupported scheme %q (use https:// or host:port)", u.Scheme)
		}
		if host == "" {
			return "", "", fmt.Errorf("no host in URL")
		}
		return host, port, nil
	}
	host, port, err = net.SplitHostPort(target)
	if err != nil {
		// No port component: bare hostname (or bare IPv6 literal) — default to 443.
		if strings.Contains(target, "://") || target == "" {
			return "", "", fmt.Errorf("invalid target %q (want host, host:port, or URL)", target)
		}
		return target, "443", nil
	}
	return host, port, nil
}

func init() {
	checkCmd.Flags().BoolVar(&checkInsecure, "insecure", false, "skip certificate verification (self-signed demos)")
	checkCmd.Flags().BoolVar(&checkClassical, "classical", false, "also probe with a classical-only client to show fallback")
	checkCmd.Flags().BoolVar(&checkRequirePQ, "require-pq", false, "exit 2 if no post-quantum group was negotiated")
	checkCmd.Flags().DurationVar(&checkTimeout, "timeout", 8*time.Second, "network timeout")
	checkCmd.Flags().BoolVar(&checkJSON, "json", false, "machine-readable JSON output")
	checkCmd.Flags().StringVar(&checkCAFile, "ca-file", "", "PEM CA certificate to verify the server (replaces system roots)")
}
