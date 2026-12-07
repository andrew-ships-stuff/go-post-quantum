# go-post-quantum — build, lint, test, and install the `gopq` CLI.
#
#   make help      show available targets   (default)
#   make build     build `gopq` into ./bin/
#   make lint      `go vet ./...` + gofmt formatting check
#   make test      run the full test suite
#   make install   install `gopq` into $(go env GOBIN or GOPATH)/bin
#                  (prints a PATH tip for your shell rc if it isn't on PATH)
#   make clean     remove local build artifacts

BIN_NAME := gopq
BIN      := bin/$(BIN_NAME)

# Where to install: $GOBIN if set, otherwise $GOPATH/bin.
GOBINDIR := $(or $(shell go env GOBIN),$(shell go env GOPATH)/bin)

.DEFAULT_GOAL := help
.DELETE_ON_ERROR:
.PHONY: help build lint test fuzz security install clean docker-build docker-setup docker-up docker-down docker-test nginx-test peer-test mysql-test mysql-inventory mysql-sign-test mldsa-tls-test aws-up aws-down aws-test gcp-up gcp-down gcp-test azure-up azure-down azure-test helm-lint docker-liboqs release-dist

help:
	@echo "go-post-quantum — available targets"
	@echo "  make build     build the '$(BIN_NAME)' CLI into ./bin/"
	@echo "  make lint      run 'go vet' and a gofmt formatting check"
	@echo "  make test      run the full test suite"
	@echo "  make fuzz      fuzz the wire parsers (FUZZTIME=30s by default)"
	@echo "  make security  run govulncheck and high-severity gosec"
	@echo "  make install   install '$(BIN_NAME)' into '$(GOBINDIR)'"
	@echo "                 (prints a PATH tip for your shell rc if it isn't on PATH)"
	@echo "  make release-dist  cross-compile release binaries + archives + checksums into dist/"
	@echo "                 (VERSION=vX.Y.Z; same artifacts the Release workflow publishes)"
	@echo "  make clean     remove local build artifacts (bin/)"
	@echo "  make docker-setup  pull and verify local PQ Docker images"
	@echo "  make docker-up     start REST, gRPC, and pqchan examples"
	@echo "  make docker-test   run local topology smoke tests"
	@echo "  make nginx-test    verify PQ TLS and REST proxying through nginx"
	@echo "  make peer-test     run two peer clients over pqchan"
	@echo "  make docker-liboqs build optional liboqs image"
	@echo "  make docker-down   stop local containers"
	@echo "  make mysql-test    run the MySQL PQC client demo"
	@echo "  make mysql-inventory inspect MySQL PQC settings with a read-only account"
	@echo "  make mysql-sign-test run MySQL CLI with ML-DSA certificates"
	@echo "  make mldsa-tls-test verify Go TLS with an ML-DSA certificate and PQ KEX"
	@echo "  make aws-up        start Floci"
	@echo "  make aws-test      run local AWS examples, including SNS to SQS"
	@echo "  make aws-down      stop Floci"
	@echo "  make gcp-test      run local Cloud Storage example"
	@echo "  make gcp-down      stop local Cloud Storage emulator"
	@echo "  make azure-test    run local Azure Blob example"
	@echo "  make azure-down    stop local Azurite emulator"
	@echo "  make helm-lint     validate the Kubernetes chart"

build:
	go build -o $(BIN) .
	@echo "built $(BIN)"

lint:
	go vet ./...
	@fmt_out=$$(gofmt -l .); \
	if [ -n "$$fmt_out" ]; then \
		echo "gofmt would reformat these files:"; \
		echo "$$fmt_out"; \
		echo ""; \
		echo "run 'gofmt -w .' to fix them."; \
		exit 1; \
	else \
		echo "gofmt: clean"; \
	fi

test:
	go test ./...

# Fuzz the security-critical wire parsers (pqchan framing/handshake, gRPC
# auth metadata, ML-DSA key decoding, hybrid key shares). Seed corpora in
# lib/*/testdata/fuzz/ run on every plain `go test`; this drives the engines
# deeper. Any crash is minimized into testdata/fuzz/ as a regression file —
# commit it. See docs/Development.md ("Fuzzing").
FUZZTIME ?= 30s

fuzz:
	go test ./lib/pqchan -run '^$$' -fuzz FuzzReadMessage -fuzztime $(FUZZTIME)
	go test ./lib/pqchan -run '^$$' -fuzz FuzzParseHello -fuzztime $(FUZZTIME)
	go test ./lib/pqchan -run '^$$' -fuzz FuzzReadRecord -fuzztime $(FUZZTIME)
	go test ./lib/grpcpq -run '^$$' -fuzz FuzzVerifyAuthMetadata -fuzztime $(FUZZTIME)
	go test ./lib/pqsig -run '^$$' -fuzz FuzzNewPublicKey -fuzztime $(FUZZTIME)
	go test ./lib/hybrid -run '^$$' -fuzz FuzzParseKeyShare -fuzztime $(FUZZTIME)

security:
	go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
	go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 -quiet -severity high -confidence medium -exclude-generated ./...

install:
	@mkdir -p "$(GOBINDIR)"
	go build -o "$(GOBINDIR)/$(BIN_NAME)" .
	@echo "installed '$(BIN_NAME)' -> $(GOBINDIR)/$(BIN_NAME)"
	@bin_dir='$(GOBINDIR)'; \
	case ":$${PATH:-}:" in *":$$bin_dir:"*) \
		echo "  '$(BIN_NAME)' is ready to use from: $$bin_dir" ;; \
	*) \
		case "$$SHELL" in \
			*zsh)   rc='$$HOME/.zshrc'  ;; \
			*bash)  rc='$$HOME/.bashrc' ;; \
			*)      rc='your shell rc file (~/.zshrc, ~/.bashrc, etc.)' ;; \
		esac; \
		echo ""; \
		printf '  tip: %s is not on your PATH.\n' "$$bin_dir"; \
		printf '  add this line to %s, then reload your shell:\n' "$$rc"; \
		printf '    export PATH="%s:$$PATH"\n' "$$bin_dir" ;; \
	esac

clean:
	rm -rf bin
	@echo "removed local build artifacts"

release-dist:
	@scripts/release.sh "$(VERSION)"

docker-build:
	docker compose -f deploy/docker-compose.yml build rest

docker-setup: docker-build
	docker compose -f deploy/docker-compose.yml --profile nginx --profile mysql --profile mysql-sign --profile peers --profile mldsa-tls config --quiet
	docker compose -f deploy/aws/docker-compose.aws.yml config --quiet
	docker compose -f deploy/gcp/docker-compose.gcp.yml config --quiet
	docker compose -f deploy/azure/docker-compose.azure.yml config --quiet
	docker compose -f deploy/docker-compose.yml --profile nginx --profile mysql pull nginx mysql
	docker run --rm nginx:stable-alpine sh -c 'nginx -V 2>&1 | grep -E "OpenSSL 3\\.(5|[6-9]|[1-9][0-9])\\."'
	docker run --rm mysql:innovation sh -ec 'mysqld --version; openssl version | grep -E "OpenSSL 3\\.(5|[6-9]|[1-9][0-9])\\."; mysql --help | grep -q -- "--force-pqc"'
	docker compose -f deploy/aws/docker-compose.aws.yml pull
	docker compose -f deploy/gcp/docker-compose.gcp.yml pull gcs
	docker compose -f deploy/azure/docker-compose.azure.yml pull azurite

docker-up: docker-build
	docker compose -f deploy/docker-compose.yml up -d rest grpc warehouse

docker-down:
	docker compose -f deploy/docker-compose.yml --profile nginx --profile mysql --profile mysql-sign --profile peers --profile mldsa-tls down

docker-test: docker-up
	docker compose -f deploy/docker-compose.yml run --rm orders
	docker compose -f deploy/docker-compose.yml run --rm rest-check
	docker compose -f deploy/docker-compose.yml run --rm grpc-check

nginx-test: docker-build
	docker compose -f deploy/docker-compose.yml --profile nginx up -d --force-recreate nginx
	docker compose -f deploy/docker-compose.yml --profile nginx run --rm nginx-check
	docker compose -f deploy/docker-compose.yml --profile nginx run --rm nginx-http-check

peer-test: docker-build
	docker compose -f deploy/docker-compose.yml --profile peers up -d --force-recreate peer-a
	docker compose -f deploy/docker-compose.yml --profile peers run --rm peer-b

docker-liboqs:
	docker build -f deploy/Dockerfile.liboqs -t gopq-liboqs:local .

mysql-test: docker-build
	docker compose -f deploy/docker-compose.yml --profile mysql up -d mysql
	docker compose -f deploy/docker-compose.yml --profile mysql run --rm mysql-client

mysql-inventory:
	docker compose -f deploy/docker-compose.yml --profile mysql up -d --wait mysql
	docker compose -f deploy/docker-compose.yml --profile mysql exec -T -e MYSQL_PWD=local-demo-only mysql mysql -h 127.0.0.1 -u root < deploy/mysql/pqc-setup.sql
	docker compose -f deploy/docker-compose.yml --profile mysql exec -T -e MYSQL_PWD=local-demo-only mysql mysql --force-pqc --ssl-mode=VERIFY_IDENTITY --ssl-ca=/certs/mysql/server.crt -h 127.0.0.1 -u crypto_audit < deploy/mysql/pqc-inventory.sql

mysql-sign-test:
	docker compose -f deploy/docker-compose.yml --profile mysql-sign up -d --wait mysql-signed
	@status=$$(docker compose -f deploy/docker-compose.yml --profile mysql-sign exec -T -e MYSQL_PWD=local-demo-only mysql-signed mysql --force-pqc --use-pqc-sign --ssl-mode=VERIFY_IDENTITY --ssl-ca=/certs/mysql-sign/ca.crt -h 127.0.0.1 -u gopq -e "SHOW SESSION STATUS WHERE Variable_name IN ('Ssl_version','Tls_key_exchange_algorithm','Tls_sign_algorithm')") || exit 1; \
	printf '%s\n' "$$status"; \
	printf '%s\n' "$$status" | grep -q 'Tls_key_exchange_algorithm.*MLKEM' && \
	printf '%s\n' "$$status" | grep -q 'Tls_sign_algorithm.*mldsa'

mldsa-tls-test: docker-build
	docker compose -f deploy/docker-compose.yml --profile mldsa-tls up -d --force-recreate mldsa-rest
	@status=$$(docker compose -f deploy/docker-compose.yml --profile mldsa-tls run --rm mldsa-check) || exit 1; \
	printf '%s\n' "$$status"; \
	printf '%s\n' "$$status" | grep -q 'Post-quantum:      true' && \
	printf '%s\n' "$$status" | grep -q 'Leaf signature:    ML-DSA-65' && \
	printf '%s\n' "$$status" | grep -q 'Cert verified:     true'

aws-up:
	docker compose -f deploy/aws/docker-compose.aws.yml up -d

aws-down:
	docker compose -f deploy/aws/docker-compose.aws.yml down

aws-test: aws-up
	docker compose -f deploy/aws/docker-compose.aws.yml build aws-demo
	docker compose -f deploy/aws/docker-compose.aws.yml run --rm aws-demo

gcp-up:
	docker compose -f deploy/gcp/docker-compose.gcp.yml up -d gcs

gcp-down:
	docker compose -f deploy/gcp/docker-compose.gcp.yml down

gcp-test: gcp-up
	docker compose -f deploy/gcp/docker-compose.gcp.yml build gcs-demo
	docker compose -f deploy/gcp/docker-compose.gcp.yml run --rm gcs-demo

helm-lint:
	helm lint deploy/helm/gopq -f deploy/helm/gopq/values-example.yaml
	helm template demo deploy/helm/gopq -f deploy/helm/gopq/values-example.yaml >/dev/null
	helm lint deploy/helm/pqchan-peers -f deploy/helm/pqchan-peers/values-example.yaml
	helm template demo deploy/helm/pqchan-peers -f deploy/helm/pqchan-peers/values-example.yaml >/dev/null

azure-up:
	docker compose -f deploy/azure/docker-compose.azure.yml up -d azurite

azure-down:
	docker compose -f deploy/azure/docker-compose.azure.yml down

azure-test: azure-up
	docker compose -f deploy/azure/docker-compose.azure.yml build azure-blob-demo
	docker compose -f deploy/azure/docker-compose.azure.yml run --rm azure-blob-demo
