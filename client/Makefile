.PHONY: build build-web test format

build: build-web

# Browser build: only the core crate and its JS bindings.
build-web:
	wasm-pack build crates/web --release --no-pack --target web --out-dir ./dist

test:
	cargo test \
		-p siros-wallet-private-data \
		-p siros-wallet-private-data-web \
		-p siros-wallet-private-data-uniffi \
		-p siros-wallet-private-data-crypto
	pnpm --filter @sirosfoundation/wallet-private-data test

format:
	cargo fmt
