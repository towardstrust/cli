SHELL := /bin/bash

BIN_NAME       := tt
GOBIN          ?= $(shell go env GOPATH)/bin
VERSION        ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT         ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "local")
LDFLAGS        := -s -w -buildid= -X github.com/towardstrust/cli/pkg/cli.Version=$(VERSION) -X github.com/towardstrust/cli/pkg/cli.Commit=$(COMMIT)

.PHONY: all compile build install test test-race clean

.DEFAULT_GOAL := compile

all: compile

compile:
	@echo "Building $(BIN_NAME) .."
	@CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o $(BIN_NAME) ./cmd/tt

build: compile

install:
	@echo "Installing $(BIN_NAME) to $(GOBIN)/$(BIN_NAME) .."
	@mkdir -p "$(GOBIN)"
	@CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="$(LDFLAGS)" -o "$(GOBIN)/$(BIN_NAME)" ./cmd/tt

test:
	@go test -count=1 ./...

test-race:
	@CGO_ENABLED=1 go test -race -count=1 ./...

clean:
	@rm -f $(BIN_NAME)
