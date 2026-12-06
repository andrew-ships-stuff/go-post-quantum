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
.PHONY: help build lint test install clean

help:
	@echo "go-post-quantum — available targets"
	@echo "  make build     build the '$(BIN_NAME)' CLI into ./bin/"
	@echo "  make lint      run 'go vet' and a gofmt formatting check"
	@echo "  make test      run the full test suite"
	@echo "  make install   install '$(BIN_NAME)' into '$(GOBINDIR)'"
	@echo "                 (prints a PATH tip for your shell rc if it isn't on PATH)"
	@echo "  make clean     remove local build artifacts (bin/)"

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

install:
	@mkdir -p "$(GOBINDIR)"
	go build -o "$(GOBINDIR)/$(BIN_NAME) ."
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
