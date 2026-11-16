.PHONY: test test-client test-server test-fuzz build-client

test: test-client test-server

test-client:
	$(MAKE) -C client test

test-server:
	$(MAKE) -C server test

test-server-fuzz:
	$(MAKE) -C server test-fuzz

build-client:
	$(MAKE) -C client build
