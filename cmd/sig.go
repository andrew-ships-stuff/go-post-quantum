package cmd

import (
	"crypto/mldsa"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

var sigCmd = &cobra.Command{
	Use:   "sig",
	Short: "Post-quantum digital signatures (ML-DSA / FIPS 204) demos",
}

var (
	sigSetFlag     string
	sigMessageFlag string
	sigContextFlag string
)

var sigDemoCmd = &cobra.Command{
	Use:   "demo",
	Short: "Sign and verify a message with ML-DSA, including tamper checks",
	RunE: func(cmd *cobra.Command, args []string) error {
		set, err := pqsig.ParseSet(sigSetFlag)
		if err != nil {
			return err
		}
		msg := []byte(sigMessageFlag)
		if sigMessageFlag == "" {
			msg = []byte("The slow path is the one that leads to the quantum computer.")
		}

		fmt.Printf("ML-DSA demo — parameter set %s (FIPS 204)\n\n", set)

		kp, err := pqsig.Generate(set)
		if err != nil {
			return err
		}
		fmt.Printf("1. KeyGen\n")
		fmt.Printf("   private key (secret):  %d-byte seed (not shown)\n", 32)
		fmt.Printf("   public key:            %d bytes\n", len(kp.Public().Bytes()))
		fmt.Printf("   fingerprint:           %s\n\n", kp.Public().Fingerprint())

		ctx := sigContextFlag
		sig, err := kp.Sign(msg, ctx)
		if err != nil {
			return err
		}
		fmt.Printf("2. Sign (context %q)\n", ctx)
		fmt.Printf("   message:               %d bytes\n", len(msg))
		fmt.Printf("   signature:             %d bytes\n\n", len(sig))

		if err := kp.Public().Verify(msg, sig, ctx); err != nil {
			return fmt.Errorf("verify failed: %w", err)
		}
		fmt.Println("3. Verify")
		fmt.Println("   ✓ signature valid")

		tampered := append([]byte(nil), msg...)
		tampered[0] ^= 0x01
		if err := kp.Public().Verify(tampered, sig, ctx); err == nil {
			return fmt.Errorf("tampered message verified — bug!")
		}
		fmt.Println("   ✓ tampered message rejected")

		if err := kp.Public().Verify(msg, sig, ctx+"-other"); err == nil {
			return fmt.Errorf("wrong context verified — bug!")
		}
		fmt.Println("   ✓ signature bound to its context (wrong context rejected)")

		fmt.Println()
		fmt.Printf("Sizes: public=%d signature=%d (compare: Ed25519 public=32 signature=64)\n",
			set.PublicKeySize(), set.SignatureSize())
		fmt.Println("Lattice signatures are bigger than classical ones — that's the current")
		fmt.Println("trade-off for quantum resistance; it matters for constrained links, not")
		fmt.Println("for service-to-service RPCs.")
		return nil
	},
}

var sigParamSetsCmd = &cobra.Command{
	Use:   "paramsets",
	Short: "List ML-DSA parameter sets and their sizes",
	Run: func(cmd *cobra.Command, args []string) {
		sets := []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}
		fmt.Printf("%-12s %-10s %-10s %-14s %s\n", "SET", "PUBLIC", "SIGNATURE", "NIST LEVEL", "NOTES")
		fmt.Printf("%-12s %-10s %-10s %-14s %s\n", "-----------", "----------", "----------", "--------------", "-----")
		notes := map[string]string{
			"ML-DSA-44": "smallest/faster; level 1",
			"ML-DSA-65": "recommended default; level 3",
			"ML-DSA-87": "highest security; level 5",
		}
		levels := map[string]string{"ML-DSA-44": "1", "ML-DSA-65": "3", "ML-DSA-87": "5"}
		for _, s := range sets {
			name := s.String()
			fmt.Printf("%-12s %-10d %-10d %-14s %s\n", name, s.PublicKeySize(), s.SignatureSize(), levels[name], notes[name])
		}
	},
}

func init() {
	sigDemoCmd.Flags().StringVar(&sigSetFlag, "set", "65", "ML-DSA parameter set: 44, 65, or 87")
	sigDemoCmd.Flags().StringVar(&sigMessageFlag, "message", "", "message to sign (default: a built-in sample)")
	sigDemoCmd.Flags().StringVar(&sigContextFlag, "context", "pq-demo/context", "signature context binding string")
	sigCmd.AddCommand(sigDemoCmd, sigParamSetsCmd)
}
