package cmd

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hpke"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/mlkemx"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

var benchCmd = &cobra.Command{
	Use:   "bench",
	Short: "Benchmark post-quantum vs classical primitives on this machine",
	Long: `Measures throughput of the algorithms this repository uses, side by side
with their classical counterparts, so you can see the real-world cost of
post-quantum cryptography:

  ML-KEM-768/1024    keygen / encaps / decaps    (post-quantum KEM, FIPS 203)
  ML-DSA-44/65/87    sign / verify               (post-quantum signatures, FIPS 204)
  HPKE seal/open     X25519 vs ML-KEM-768 vs     (RFC 9180 pipelines: KEM +
                      X-Wing (default suite)      HKDF + AES-256-GCM)
  X25519             keygen + DH                 (classical key exchange baseline)
  Ed25519            sign / verify               (classical signature baseline)
  RSA-2048           sign / verify               (legacy baseline)
  TLS 1.3 + PQ       full handshake over loopback (end-to-end, verifies
                      X25519MLKEM768 is actually negotiated)

Use --quick for a shorter run. Numbers are single-threaded operations per
second on this machine; your mileage will vary.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		iters := benchIters
		if benchQuick {
			iters /= 4
		}
		w := cmd.OutOrStdout()
		fmt.Fprintf(w, "gopq bench — %s %s/%s, base iterations %d\n\n",
			runtime.Version(), runtime.GOOS, runtime.GOARCH, iters)
		return runBench(w, iters)
	},
}

var (
	benchQuick bool
	benchIters int
)

type benchRow struct {
	algo    string
	op      string
	n       int
	elapsed time.Duration
	err     string
}

func runBench(w io.Writer, iters int) error {
	var rows []benchRow

	measure := func(algo, op string, n int, fn func() error) {
		start := time.Now()
		var lastErr error
		for i := 0; i < n; i++ {
			if err := fn(); err != nil {
				lastErr = err
				break
			}
		}
		rows = append(rows, benchRow{algo: algo, op: op, n: n, elapsed: time.Since(start), err: errString(lastErr)})
	}

	// --- ML-KEM (post-quantum key encapsulation) ---
	for _, set := range []mlkemx.Set{mlkemx.Set768, mlkemx.Set1024} {
		name := set.String()
		measure(name, "keygen", iters, func() error {
			_, err := mlkemx.Generate(set)
			return err
		})
		kp, err := mlkemx.Generate(set)
		if err != nil {
			return err
		}
		_, ct := kp.Encapsulate()
		measure(name, "encaps", iters*4, func() error {
			kp.Public().Encapsulate()
			return nil
		})
		measure(name, "decaps", iters*4, func() error {
			_, err := kp.Decapsulate(ct)
			return err
		})
	}

	// --- ML-DSA (post-quantum signatures) ---
	for _, setName := range []string{"44", "65", "87"} {
		set, err := pqsig.ParseSet(setName)
		if err != nil {
			return err
		}
		kp, err := pqsig.Generate(set)
		if err != nil {
			return err
		}
		msg := []byte("benchmark message for ML-DSA signing operations")
		measure(set.String(), "sign", iters, func() error {
			_, err := kp.Sign(msg, "bench")
			return err
		})
		sig, err := kp.Sign(msg, "bench")
		if err != nil {
			return err
		}
		measure(set.String(), "verify", iters*4, func() error {
			return kp.Public().Verify(msg, sig, "bench")
		})
	}

	// --- X25519 (classical key exchange baseline) ---
	x25519 := ecdh.X25519()
	measure("X25519", "keygen+DH", iters*4, func() error {
		priv, err := x25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		peer, err := x25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		_, err = priv.ECDH(peer.PublicKey())
		return err
	})

	// --- HPKE seal/open pipelines (RFC 9180: KEM + HKDF + AES-256-GCM) ---
	for _, s := range []hpke.Suite{hpke.X25519, hpke.MLKEM768, hpke.Default} {
		name := "HPKE-" + strings.ToUpper(s.Name)
		kp, err := hpke.GenerateKey(s)
		if err != nil {
			return err
		}
		info := []byte("bench")
		msg := []byte("benchmark message for HPKE seal and open operations")
		measure(name, "seal", iters*4, func() error {
			_, err := hpke.Seal(s, kp.Public(), info, msg)
			return err
		})
		blob, err := hpke.Seal(s, kp.Public(), info, msg)
		if err != nil {
			return err
		}
		measure(name, "open", iters*4, func() error {
			_, err := hpke.Open(s, kp.Private(), info, blob)
			return err
		})
	}

	// --- Ed25519 (classical signature baseline) ---
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	edMsg := []byte("benchmark message for ed25519 signing operations")
	edSig := ed25519.Sign(edPriv, edMsg)
	measure("Ed25519", "sign", iters*4, func() error {
		ed25519.Sign(edPriv, edMsg)
		return nil
	})
	measure("Ed25519", "verify", iters*16, func() error {
		if !ed25519.Verify(edPub, edMsg, edSig) {
			return fmt.Errorf("ed25519 verify failed")
		}
		return nil
	})

	// --- RSA-2048 (legacy baseline) ---
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	rsaDigest := sha256.Sum256([]byte("benchmark message for RSA signing operations"))
	rsaSig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, 0, rsaDigest[:])
	if err != nil {
		return err
	}
	measure("RSA-2048", "sign", iters/2+1, func() error {
		_, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, 0, rsaDigest[:])
		return err
	})
	measure("RSA-2048", "verify", iters*4, func() error {
		return rsa.VerifyPKCS1v15(&rsaKey.PublicKey, 0, rsaDigest[:], rsaSig)
	})

	// --- End-to-end TLS 1.3 handshake with the PQ hybrid group ---
	tlsCert, err := tlsq.SelfSigned([]string{"localhost"}, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsCert.Certificate[0]}))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsq.ServerConfig(tlsCert))
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	n := iters/4 + 1
	measure("TLS1.3+PQ", "handshake (loopback)", n, func() error {
		return tlsHandshakeOnce(ln.Addr().String(), pool)
	})

	printBenchTable(w, rows)
	return nil
}

func tlsHandshakeOnce(addr string, pool *x509.CertPool) error {
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		return err
	}
	tc := tls.Client(nc, tlsq.ClientConfig("localhost", pool, false))
	if err := tc.Handshake(); err != nil {
		nc.Close()
		return err
	}
	cs := tc.ConnectionState()
	tc.Close()
	if cs.CurveID != tls.X25519MLKEM768 {
		return fmt.Errorf("expected X25519MLKEM768 (4588), got %d (%s)",
			cs.CurveID, tlsq.GroupInfo(cs.CurveID).Name)
	}
	return nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func printBenchTable(w io.Writer, rows []benchRow) {
	fmt.Fprintf(w, "%-14s %-22s %12s %12s %12s\n", "ALGORITHM", "OPERATION", "OPS/SEC", "PER-OP", "ITERATIONS")
	fmt.Fprintf(w, "%-14s %-22s %12s %12s %12s\n",
		"-------------", "----------------------", "------------", "------------", "------------")
	for _, r := range rows {
		if r.err != "" {
			fmt.Fprintf(w, "%-14s %-22s %12s %12s %12d  ERROR: %s\n", r.algo, r.op, "-", "-", r.n, r.err)
			continue
		}
		opsSec := float64(r.n) / r.elapsed.Seconds()
		perOp := r.elapsed / time.Duration(r.n)
		fmt.Fprintf(w, "%-14s %-22s %12.0f %12s %12d\n",
			r.algo, r.op, opsSec, perOp.Round(time.Microsecond), r.n)
	}
	fmt.Fprintf(w, "\nNotes:\n")
	fmt.Fprintf(w, "  • ML-KEM keygen is the expensive step — and it's the CLIENT's cost\n")
	fmt.Fprintf(w, "    per TLS connection (the server only encapsulates, which is cheap).\n")
	fmt.Fprintf(w, "  • HPKE rows are full seal/open pipelines (KEM + HKDF + AES-256-GCM);\n")
	fmt.Fprintf(w, "    HPKE-XWING is the default suite — the X-Wing MLKEM768-X25519 hybrid.\n")
	fmt.Fprintf(w, "  • ML-DSA signatures are far larger than Ed25519's; on service meshes\n")
	fmt.Fprintf(w, "    bandwidth, not CPU, is usually the binding constraint.\n")
	fmt.Fprintf(w, "  • The TLS row is a full end-to-end handshake over loopback with the\n")
	fmt.Fprintf(w, "    X25519MLKEM768 hybrid group negotiated (verified per iteration).\n")
}

func init() {
	benchCmd.Flags().BoolVar(&benchQuick, "quick", false, "run fewer iterations")
	benchCmd.Flags().IntVar(&benchIters, "iters", 2000, "base iteration count")
}
