.PHONY: test test-fuzz format lint

GOLANGCI_LINT_VERSION := v2.15.0
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) lint
test:
	go test -race ./...

test-fuzz:
	go test -v -fuzz=FuzzAppend -fuzztime=30s

format:
	go fmt ./...

lint:
	$(GOLANGCI_LINT) run ./...
