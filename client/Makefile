.PHONY: build build-web test

build: build-web

# Browser build: only the core crate and its JS bindings.
build-web:
	wasm-pack build crates/web --release --no-pack --target web --out-dir ../../dist/web

test:
	cargo test -p siros-wallet-private-data
