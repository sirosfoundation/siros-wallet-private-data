.PHONY: test test-client test-server

test: test-client test-server

test-client:
	$(MAKE) -C client test

test-server:
	cd server && go test ./...
