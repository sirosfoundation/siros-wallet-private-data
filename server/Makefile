.PHONY: test test-fuzz

test:
	go test -race ./...

test-fuzz:
	go test -v -fuzz=FuzzAppend -fuzztime=30s
