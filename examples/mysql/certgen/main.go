// Command certgen creates a self-signed MySQL demo certificate with DNS SANs.
package main

import (
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
)

func main() {
	cf, kf, _, err := tlsq.EnsureCertFiles("/work/certs/mysql", []string{"mysql", "localhost"}, []string{"127.0.0.1"}, 24*time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	// Official mysql:innovation runs mysqld as UID/GID 999.
	for _, path := range []string{filepath.Dir(cf), cf, kf} {
		if err := os.Chown(path, 999, 999); err != nil {
			log.Fatal(err)
		}
	}
}
