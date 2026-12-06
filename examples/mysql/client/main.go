// Command mysql-client demonstrates a fresh, hybrid TLS 1.3 connection to
// MySQL Innovation. It fails if either the TLS stack or MySQL cannot report
// post-quantum key exchange. Credentials are local demo values only.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/andrew-ships-stuff/go-post-quantum/lib/tlsq"
	mysql "github.com/go-sql-driver/mysql"
)

func main() {
	dsn := os.Getenv("MYSQL_DSN")
	if dsn == "" {
		dsn = "gopq:local-demo-only@tcp(127.0.0.1:3307)/gopq"
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		log.Fatal(err)
	}
	caFile := os.Getenv("MYSQL_CA_FILE")
	if caFile == "" {
		caFile = "certs/mysql/server.crt"
	}
	// #nosec G703 -- the operator deliberately selects a local CA file path.
	pem, err := os.ReadFile(caFile)
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatal("invalid MySQL CA PEM")
	}
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		log.Fatal(err)
	}
	const tlsName = "gopq-local-pq"
	err = mysql.RegisterTLSConfig(tlsName, &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: host,
		VerifyConnection: func(cs tls.ConnectionState) error {
			info := tlsq.Inspect(&cs)
			fmt.Printf("Go TLS: version=%s group=%s pq=%t\n", info.Version, info.Group.Name, info.Group.PostQuantum)
			if !tlsq.IsPostQuantumGroup(cs.CurveID) {
				return fmt.Errorf("MySQL did not negotiate a PQ TLS group")
			}
			return nil
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	cfg.TLSConfig = tlsName
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0) // fresh connection; resumed sessions omit KEX status
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx, "SHOW SESSION STATUS WHERE Variable_name IN ('Ssl_version','Ssl_cipher','Tls_key_exchange_algorithm','Tls_sign_algorithm')")
	if err != nil {
		log.Fatal(err)
	}
	defer rows.Close()
	status := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			log.Fatal(err)
		}
		status[k] = v
		fmt.Printf("MySQL %s=%s\n", k, v)
	}
	if err := rows.Err(); err != nil {
		log.Fatal(err)
	}
	kex := status["Tls_key_exchange_algorithm"]
	if !strings.Contains(strings.ToUpper(kex), "MLKEM") {
		log.Fatalf("MySQL session did not report a PQ KEX (got %q)", kex)
	}
	var note string
	if err := db.QueryRowContext(ctx, "SELECT note FROM demo WHERE id=1").Scan(&note); err != nil {
		log.Fatal(err)
	}
	fmt.Println("query:", note)
}
