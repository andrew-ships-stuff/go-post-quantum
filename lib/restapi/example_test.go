// Runnable examples for pkg.go.dev. Each one demonstrates the canonical
// use of the package and its output is verified by `go test`.
package restapi_test

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/pqsig"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/restapi"
	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

// ExampleNewServer shows the canonical quantum-safe REST setup. Go 1.24+
// negotiates the X25519MLKEM768 hybrid automatically on TLS 1.3 — nothing
// here could disable it (tlsq never sets CurvePreferences). Setting
// StrictTLS13 would require TLS 1.3 so every handshake is PQ-capable.
func ExampleNewServer() {
	cert, err := tlsq.SelfSigned([]string{"localhost"}, []string{"127.0.0.1"}, 90*24*time.Hour)
	if err != nil {
		panic(err)
	}
	identity, err := pqsig.Generate(pqsig.DefaultSet()) // signs /echo responses
	if err != nil {
		panic(err)
	}
	if _, err := restapi.NewServer(restapi.Options{
		Addr:     ":8443",
		Cert:     cert,
		Identity: identity,
	}); err != nil {
		panic(err)
	}
	// In a real program: srv, _ := restapi.NewServer(opts); log.Fatal(srv.ListenAndServe())
	fmt.Println("server constructed")
	// Output:
	// server constructed
}

// ExampleVerifyEchoSignature shows how a client verifies an ML-DSA-signed
// /echo response. VerifyEchoSignature returns the signing key's fingerprint;
// compare it against an out-of-band trusted value in production (the response
// carries the key for demo convenience).
func ExampleVerifyEchoSignature() {
	identity, err := pqsig.Generate(pqsig.DefaultSet())
	if err != nil {
		panic(err)
	}
	nonce, err := pqsig.RandomNonce(16)
	if err != nil {
		panic(err)
	}
	message := "hello pq"
	// The server signs nonce || message, bound to the echo endpoint's context.
	payload := append(append([]byte{}, nonce...), []byte(message)...)
	signature, err := identity.Sign(payload, restapi.EchoSignContext)
	if err != nil {
		panic(err)
	}
	pubPEM, err := identity.Public().MarshalPEM()
	if err != nil {
		panic(err)
	}

	resp := &restapi.EchoResponse{
		Echo:                 message,
		Nonce:                hex.EncodeToString(nonce),
		Signed:               true,
		Signature:            base64.StdEncoding.EncodeToString(signature),
		IdentityPublicKeyPEM: base64.StdEncoding.EncodeToString(pubPEM),
		Context:              restapi.EchoSignContext,
	}
	fingerprint, err := restapi.VerifyEchoSignature(resp)
	if err != nil {
		panic(err)
	}
	fmt.Println("signature verified:", fingerprint == identity.Public().Fingerprint())

	// Tampering with the echoed message invalidates the signature.
	tampered := *resp
	tampered.Echo = "evil"
	_, err = restapi.VerifyEchoSignature(&tampered)
	fmt.Println("tampered response rejected:", err != nil)
	// Output:
	// signature verified: true
	// tampered response rejected: true
}
