#!/bin/sh
set -eu
out=${1:-/certs/mysql-sign}
mkdir -p "$out"
if [ ! -f "$out/ca.crt" ] || [ ! -f "$out/server.crt" ] || [ ! -f "$out/client.crt" ] || ! openssl x509 -in "$out/ca.crt" -checkend 86400 -noout >/dev/null 2>&1; then
  openssl genpkey -algorithm ML-DSA-65 -out "$out/ca.key"
  openssl req -new -x509 -key "$out/ca.key" -out "$out/ca.crt" -days 30 -subj '/CN=gopq local ML-DSA CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
  openssl genpkey -algorithm ML-DSA-65 -out "$out/server.key"
  openssl req -new -key "$out/server.key" -out "$out/server.csr" -subj '/CN=mysql-signed'
  printf '%s\n' 'basicConstraints=CA:FALSE' 'keyUsage=digitalSignature' 'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:mysql-signed,DNS:localhost,IP:127.0.0.1' > "$out/server.ext"
  openssl x509 -req -in "$out/server.csr" -CA "$out/ca.crt" -CAkey "$out/ca.key" -CAcreateserial -out "$out/server.crt" -days 30 -extfile "$out/server.ext"
  openssl genpkey -algorithm ML-DSA-65 -out "$out/client.key"
  openssl req -new -key "$out/client.key" -out "$out/client.csr" -subj '/CN=gopq mysql CLI'
  printf '%s\n' 'basicConstraints=CA:FALSE' 'keyUsage=digitalSignature' 'extendedKeyUsage=clientAuth' > "$out/client.ext"
  openssl x509 -req -in "$out/client.csr" -CA "$out/ca.crt" -CAkey "$out/ca.key" -CAcreateserial -out "$out/client.crt" -days 30 -extfile "$out/client.ext"
fi
chown 999:999 "$out" "$out/ca.crt" "$out/server.crt" "$out/server.key"
chown 0:0 "$out/ca.key" "$out/client.key"
chmod 700 "$out"
chmod 600 "$out"/*.key
openssl verify -CAfile "$out/ca.crt" "$out/server.crt" "$out/client.crt"
