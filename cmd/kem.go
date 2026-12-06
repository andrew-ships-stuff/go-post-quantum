package cmd

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/hybrid"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/mlkemx"
)

var kemCmd = &cobra.Command{
	Use:   "kem",
	Short: "Key encapsulation mechanism (ML-KEM) demos",
}

var kemSetFlag string

var kemDemoCmd = &cobra.Command{
	Use:   "demo",
	Short: "Run a full ML-KEM encapsulation/decapsulation round trip",
	Long: `Demonstrates the three KEM steps from FIPS 203:

  1. KeyGen    — generate an encapsulation key (public) and decapsulation key (secret)
  2. Encaps    — anyone with the public key produces a ciphertext + shared secret
  3. Decaps    — the secret key holder recovers the same shared secret

This is exactly the primitive behind TLS's X25519MLKEM768 hybrid group
(try ` + "`gopq kem hybrid`" + ` to see the full hybrid construction).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		set, err := mlkemx.ParseSet(kemSetFlag)
		if err != nil {
			return err
		}
		fmt.Printf("ML-KEM demo — parameter set %s (FIPS 203)\n\n", set)

		kp, err := mlkemx.Generate(set)
		if err != nil {
			return err
		}
		pub := kp.Public()

		fmt.Printf("1. KeyGen\n")
		fmt.Printf("   encapsulation key (public):   %d bytes  %s...\n", len(pub.Bytes()), hexPreview(pub.Bytes()))
		fmt.Printf("   decapsulation key (secret):   %d-byte seed (not shown)\n\n", set.SecretSize())

		sharedKey, ciphertext := pub.Encapsulate()
		fmt.Printf("2. Encapsulate (sender side)\n")
		fmt.Printf("   ciphertext:                   %d bytes  %s...\n", len(ciphertext), hexPreview(ciphertext))
		fmt.Printf("   shared secret:                %d bytes  %s...\n\n", len(sharedKey), hexPreview(sharedKey))

		recovered, err := kp.Decapsulate(ciphertext)
		if err != nil {
			return fmt.Errorf("decapsulate: %w", err)
		}
		fmt.Printf("3. Decapsulate (receiver side)\n")
		fmt.Printf("   recovered shared secret:      %d bytes  %s...\n\n", len(recovered), hexPreview(recovered))

		if !bytes.Equal(sharedKey, recovered) {
			return fmt.Errorf("shared secrets do not match — this should never happen")
		}
		fmt.Println("✓ shared secrets match — a symmetric key (e.g. AES-256-GCM) can now")
		fmt.Println("  be derived from this secret via HKDF and used to protect traffic.")
		fmt.Println()
		fmt.Printf("Sizes: public=%d  ciphertext=%d  shared=%d\n",
			set.PublicSize(), set.CiphertextSize(), set.SharedKeySize())
		return nil
	},
}

var kemHybridCmd = &cobra.Command{
	Use:   "hybrid",
	Short: "Run the X25519 + ML-KEM-768 hybrid exchange used by TLS 1.3",
	Long: `Demonstrates the hybrid key exchange that Go's crypto/tls negotiates
automatically as X25519MLKEM768 (IANA group 0x11ec) on TLS 1.3 connections.

The construction combines:
  • X25519 elliptic-curve Diffie-Hellman (classical, fast, battle-tested)
  • ML-KEM-768 key encapsulation (post-quantum, FIPS 203)

The session secret is secure if EITHER component remains secure — this is
why NIST, the IETF, Cloudflare, and Google all ship hybrids. See lib/hybrid
for the inspectable implementation.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Println("Hybrid X25519MLKEM768 exchange (lib/hybrid)")
		fmt.Println()

		initiator, err := hybrid.NewInitiator()
		if err != nil {
			return err
		}
		pk := initiator.Public()
		fmt.Printf("Initiator (TLS client role)\n")
		fmt.Printf("  X25519 public key:    %d bytes  %s...\n", len(pk.X25519[:]), hexPreview(pk.X25519[:]))
		fmt.Printf("  ML-KEM-768 public:    %d bytes  %s...\n\n", len(pk.MLKEM), hexPreview(pk.MLKEM))

		share, serverSecret, err := hybrid.NewResponder().Handle(pk)
		if err != nil {
			return err
		}
		fmt.Printf("Responder (TLS server role)\n")
		fmt.Printf("  ephemeral X25519:     %d bytes  %s...\n", len(share.X25519[:]), hexPreview(share.X25519[:]))
		fmt.Printf("  ML-KEM ciphertext:    %d bytes  %s...\n\n", len(share.Ciphertext), hexPreview(share.Ciphertext))

		clientSecret, err := initiator.Finish(share)
		if err != nil {
			return err
		}
		fmt.Printf("Shared secrets\n")
		fmt.Printf("  initiator secret:     %d bytes  %s...\n", len(clientSecret), hexPreview(clientSecret))
		fmt.Printf("  responder secret:     %d bytes  %s...\n\n", len(serverSecret), hexPreview(serverSecret))

		if !bytes.Equal(clientSecret, serverSecret) {
			return fmt.Errorf("hybrid secrets differ — bug!")
		}
		fmt.Println("✓ secrets match (X25519 secret || ML-KEM secret, 64 bytes)")

		c2s, s2c, err := hybrid.DeriveChannelKeys(clientSecret, "pq-demo/v1")
		if err != nil {
			return err
		}
		_ = c2s
		_ = s2c
		fmt.Println("  derived channel keys: client→server + server→client AES-256-GCM AEADs ✓")
		fmt.Println()

		fmt.Println("Note: in real TLS 1.3 this secret feeds the TLS key schedule;")
		fmt.Println("      the GODEBUG=tlsmlkem=0 switch disables the hybrid group.")
		return nil
	},
}

func hexPreview(b []byte) string {
	const max = 16
	if len(b) <= max {
		return hex.EncodeToString(b)
	}
	return hex.EncodeToString(b[:max])
}

func init() {
	kemDemoCmd.Flags().StringVar(&kemSetFlag, "set", "768", "ML-KEM parameter set: 768 or 1024")
	kemCmd.AddCommand(kemDemoCmd, kemHybridCmd)
}
