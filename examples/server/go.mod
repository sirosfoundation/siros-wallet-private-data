// Local-only example: never published.
module example/private-data-server

go 1.25

require (
	github.com/fxamacker/cbor/v2 v2.10.0
	github.com/sirosfoundation/siros-wallet-private-data/server v0.0.0
)

require github.com/x448/float16 v0.8.4 // indirect

// Always build against the library in this repo.
replace github.com/sirosfoundation/siros-wallet-private-data/server => ../../server
