package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/mlkemx"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
)

var keysCmd = &cobra.Command{
	Use:   "keys",
	Short: "Generate and inspect post-quantum key material",
}

var (
	keysDir       string
	keysName      string
	keysKEM       string
	keysSig       string
	keysIfMissing bool
)

var keysGenCmd = &cobra.Command{
	Use:   "gen",
	Short: "Generate ML-KEM (KEM) and ML-DSA (signature) key pairs",
	Long: `Generate post-quantum key material and store it as PEM files.

For a name N and directory D you get four files:

  D/N.kem.key   ML-KEM private key (secret seed — keep it safe, mode 0600)
  D/N.kem.pub   ML-KEM encapsulation key (public)
  D/N.sig.key   ML-DSA private key (secret seed — mode 0600)
  D/N.sig.pub   ML-DSA verification key (public)

These are the identities used by ` + "`gopq s2s`" + ` (service-to-service channels)
and can be imported by any program using lib/mlkemx and lib/pqsig.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := os.MkdirAll(keysDir, 0o700); err != nil {
			return fmt.Errorf("create keys dir: %w", err)
		}

		kemSet, err := mlkemx.ParseSet(keysKEM)
		if err != nil {
			return err
		}
		sigSet, err := pqsig.ParseSet(keysSig)
		if err != nil {
			return err
		}

		kemPrivPath := filepath.Join(keysDir, keysName+".kem.key")
		kemPubPath := filepath.Join(keysDir, keysName+".kem.pub")
		sigPrivPath := filepath.Join(keysDir, keysName+".sig.key")
		sigPubPath := filepath.Join(keysDir, keysName+".sig.pub")

		if keysIfMissing {
			if _, err := os.Stat(kemPrivPath); err == nil {
				if _, err := os.Stat(sigPrivPath); err == nil {
					fmt.Printf("key material already present in %s — skipping (remove the *.key files to regenerate)\n", keysDir)
					return nil
				}
			}
		}

		kp, err := mlkemx.Generate(kemSet)
		if err != nil {
			return err
		}
		if err := writePEMFile(kemPrivPath, kp.MarshalPrivatePEM, 0o600); err != nil {
			return err
		}
		if err := writePEMFile(kemPubPath, kp.MarshalPublicPEM, 0o644); err != nil {
			return err
		}

		sp, err := pqsig.Generate(sigSet)
		if err != nil {
			return err
		}
		if err := writePEMFile(sigPrivPath, sp.MarshalPrivatePEM, 0o600); err != nil {
			return err
		}
		if err := writePEMFile(sigPubPath, sp.MarshalPublicPEM, 0o644); err != nil {
			return err
		}

		fmt.Printf("Generated %s key material in %s:\n\n", keysName, keysDir)
		fmt.Printf("  KEM  (key encapsulation)  %s\n", kemSet)
		fmt.Printf("    private: %s  (secret, %d-byte seed)\n", kemPrivPath, kemSet.SecretSize())
		fmt.Printf("    public:  %s  (%d bytes)\n", kemPubPath, kemSet.PublicSize())
		fmt.Printf("  SIG  (digital signature)  %s\n", sigSet)
		fmt.Printf("    private: %s  (secret, %d-byte seed)\n", sigPrivPath, 32)
		fmt.Printf("    public:  %s  (%d bytes)\n", sigPubPath, sigSet.PublicKeySize())
		fmt.Printf("    fingerprint: %s\n", sp.Public().Fingerprint())
		fmt.Println("\nTreat *.key files like passwords. Share only *.pub files.")
		return nil
	},
}

var keysInspectCmd = &cobra.Command{
	Use:   "inspect FILE...",
	Short: "Inspect PEM key files (type, sizes, fingerprints)",
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return fmt.Errorf("provide at least one PEM file")
		}
		for _, path := range args {
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			fmt.Printf("%s\n", path)
			describePEM(data)
			fmt.Println()
		}
		return nil
	},
}

func describePEM(data []byte) {
	// Reuse the library loaders to identify and describe the key.
	if kp, err := mlkemx.LoadPrivatePEM(data); err == nil {
		fmt.Printf("  type:   ML-KEM private key (%s)\n", kp.Set)
		fmt.Printf("  secret: YES — seed %d bytes\n", kp.Set.SecretSize())
		fmt.Printf("  public: %s encapsulation key, %d bytes\n", kp.Set, kp.Set.PublicSize())
		return
	}
	if pub, err := mlkemx.LoadPublicPEM(data); err == nil {
		fmt.Printf("  type:   ML-KEM public key (%s)\n", pub.Set)
		fmt.Printf("  size:   %d bytes\n", len(pub.Bytes()))
		fmt.Printf("  usage:  encapsulate shared keys to this key\n")
		return
	}
	if sp, err := pqsig.LoadPrivatePEM(data); err == nil {
		fmt.Printf("  type:   ML-DSA private key (%s)\n", sp.Params)
		fmt.Printf("  secret: YES — seed %d bytes\n", len(sp.Seed()))
		fmt.Printf("  public: %d bytes, fingerprint %s\n", sp.Params.PublicKeySize(), sp.Public().Fingerprint())
		return
	}
	if pub, err := pqsig.LoadPublicPEM(data); err == nil {
		fmt.Printf("  type:   ML-DSA public key (%s)\n", pub.Params)
		fmt.Printf("  size:   %d bytes\n", len(pub.Bytes()))
		fmt.Printf("  fingerprint: %s\n", pub.Fingerprint())
		return
	}
	fmt.Println("  type:   unrecognized PQ key PEM")
}

func writePEMFile(path string, marshal func() ([]byte, error), mode os.FileMode) error {
	data, err := marshal()
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, mode)
}

func init() {
	keysGenCmd.Flags().StringVar(&keysDir, "dir", "keys", "directory to write key files into")
	keysGenCmd.Flags().StringVar(&keysName, "name", "service", "base name for the key files")
	keysGenCmd.Flags().StringVar(&keysKEM, "kem", "768", "ML-KEM parameter set: 768 or 1024")
	keysGenCmd.Flags().StringVar(&keysSig, "sig", "65", "ML-DSA parameter set: 44, 65, or 87")
	keysGenCmd.Flags().BoolVar(&keysIfMissing, "if-missing", false, "skip generation if the key files already exist")
	keysCmd.AddCommand(keysGenCmd, keysInspectCmd)
}
