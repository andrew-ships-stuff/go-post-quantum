package cmd

import (
	"bytes"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hpke"
)

var hpkeCmd = &cobra.Command{
	Use:   "hpke",
	Short: "Hybrid Public Key Encryption (HPKE, RFC 9180) demos",
}

var hpkeSuiteFlag string

var hpkeDemoCmd = &cobra.Command{
	Use:   "demo",
	Short: "Run a full HPKE seal/open round trip",
	Long: `Demonstrates HPKE (RFC 9180): encrypt a message to a recipient's public
encapsulation key, with the KEM, KDF, and AEAD standardized as a suite.

  1. KeyGen    — recipient generates an encapsulation key (public) and
                 decapsulation key (secret)
  2. Seal      — sender encapsulates and encrypts in one call (enc || ciphertext)
  3. Open      — recipient decapsulates and decrypts with the secret key

Unlike a raw KEM (gopq kem demo), HPKE standardizes the whole pipeline:
key derivation, nonce management, AAD binding, and an exporter mode. The
default suite is X-Wing (MLKEM768-X25519), the post-quantum hybrid from
draft-ietf-hpke-pq — secure if either component is, like TLS's
X25519MLKEM768 group.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		suite, err := hpke.ParseSuite(hpkeSuiteFlag)
		if err != nil {
			return err
		}
		pq := "classical baseline"
		if suite.PostQuantum() {
			pq = "post-quantum"
		}
		fmt.Printf("HPKE demo — suite %s\n", suite)
		fmt.Printf("KEM: %s (%s)\n\n", kemLabel(suite.KemID), pq)

		kp, err := hpke.GenerateKey(suite)
		if err != nil {
			return err
		}
		info := []byte("gopq-hpke-demo/v1")
		plaintext := []byte("meet me at the post-quantum checkpoint")

		fmt.Printf("1. KeyGen (recipient)\n")
		fmt.Printf("   encapsulation key (public):   %d bytes  %s...\n\n",
			len(kp.Public().Bytes()), hexPreview(kp.Public().Bytes()))

		blob, err := hpke.Seal(suite, kp.Public(), info, plaintext)
		if err != nil {
			return err
		}
		fmt.Printf("2. Seal (sender side)\n")
		fmt.Printf("   sealed blob (enc||ciphertext): %d bytes  %s...\n\n",
			len(blob), hexPreview(blob))

		recovered, err := hpke.Open(suite, kp.Private(), info, blob)
		if err != nil {
			return err
		}
		fmt.Printf("3. Open (receiver side)\n")
		fmt.Printf("   recovered plaintext:          %q\n\n", recovered)

		if !bytes.Equal(recovered, plaintext) {
			return fmt.Errorf("plaintext mismatch — this should never happen")
		}
		fmt.Println("✓ one-shot round trip works; the info binding (\"gopq-hpke-demo/v1\")")
		fmt.Println("  must match on both sides, like pqsig's signing contexts.")
		fmt.Println()

		// Stateful session: enc transported once, records sealed in order.
		enc, snd, err := hpke.NewSender(suite, kp.Public(), info)
		if err != nil {
			return err
		}
		rcv, err := hpke.NewRecipient(suite, kp.Private(), enc, info)
		if err != nil {
			return err
		}
		aad := []byte("record-header")
		ct, err := snd.Seal(aad, []byte("session record one"))
		if err != nil {
			return err
		}
		pt, err := rcv.Open(aad, ct)
		if err != nil {
			return err
		}
		fmt.Printf("4. Stateful session (sequence-numbered AEAD records)\n")
		fmt.Printf("   encapsulated key (enc):       %d bytes  %s...\n", len(enc), hexPreview(enc))
		fmt.Printf("   record one:                   %q\n", pt)

		secret1, err := snd.Export("key-confirmation", 32)
		if err != nil {
			return err
		}
		secret2, err := rcv.Export("key-confirmation", 32)
		if err != nil {
			return err
		}
		if !bytes.Equal(secret1, secret2) {
			return fmt.Errorf("exporter secrets differ — bug!")
		}
		fmt.Printf("   exporter (32 bytes):          %s...  ✓ both sides agree\n\n", hexPreview(secret1))

		fmt.Println("Suites: gopq hpke demo --suite <xwing|mlkem768|mlkem1024|")
		fmt.Println("        mlkem768-p256|mlkem1024-p384|x25519>")
		return nil
	},
}

var hpkeSuitesCmd = &cobra.Command{
	Use:   "suites",
	Short: "List the HPKE cipher-suite presets",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Printf("%-14s %-46s %s\n", "NAME", "SUITE", "PQ?")
		for _, s := range hpke.Suites() {
			pq := "no"
			if s.PostQuantum() {
				pq = "yes"
			}
			fmt.Printf("%-14s %-46s %s\n", s.Name, s, pq)
		}
		fmt.Println()
		fmt.Println("All presets use HKDF-SHA256 + AES-256-GCM; the KEM is the variable part.")
		fmt.Println("PQ KEM identifiers come from draft-ietf-hpke-pq (a draft, not a final RFC).")
		return nil
	},
}

func kemLabel(id uint16) string {
	switch id {
	case hpke.KEMXWing:
		return "MLKEM768-X25519 (X-Wing hybrid)"
	case hpke.KEMMLKEM768:
		return "ML-KEM-768 (FIPS 203)"
	case hpke.KEMMLKEM1024:
		return "ML-KEM-1024 (FIPS 203)"
	case hpke.KEMMLKEM768P256:
		return "MLKEM768-P256 hybrid"
	case hpke.KEMMLKEM1024P384:
		return "MLKEM1024-P384 hybrid"
	case hpke.KEMX25519:
		return "X25519 (classical)"
	default:
		return fmt.Sprintf("KEM-0x%04x", id)
	}
}

func init() {
	hpkeDemoCmd.Flags().StringVar(&hpkeSuiteFlag, "suite", "", "cipher suite: xwing, mlkem768, mlkem1024, mlkem768-p256, mlkem1024-p384, or x25519 (default xwing)")
	hpkeCmd.AddCommand(hpkeDemoCmd, hpkeSuitesCmd)
}
