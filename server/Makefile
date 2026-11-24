.PHONY: test test-fuzz format

test:
	go test -race ./...

test-fuzz:
	go test -v -fuzz=FuzzAppend -fuzztime=30s

format:
	go fmt ./...
