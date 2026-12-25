---
"@sirosfoundation/wallet-private-data": minor
"@sirosfoundation/wallet-private-data-core": minor
"@sirosfoundation/wallet-private-data-uniffi": minor
---

Export the private data store on every client surface: the uniffi crate's
`PrivateDataStore` (the mobile SDKs) and the wasm crate's twin (the web
mini-wallet), both wrapping the same core document.

- uniffi: `private_data` module — the store (new/load/save/apply/canWrite),
  credentials, keypairs, presentations, settings and extensions, with the
  host's structured values crossing as JSON text and the update bytes the
  host forwards to its other sessions.
- wasm: the same surface as a `PrivateDataStore` with opaque input records
  (`new PrivateDataCredentialInput(...)`, `new PrivateDataKeypairInput(...)`),
  async `addCredential`, and the same error `code`s on thrown JS errors.
- core: `PrivateDataError` implements `CoreError` (the codes are defined
  once, next to the error, and both wrappers share them), the JSON-text
  bridge (`any_to_json`/`json_to_any`) lives in core so both wrappers behave
  identically, and `DocumentError` is re-exported as part of the module's
  public error surface.

Malformed host values (a batch id that isn't a UUID, metadata that isn't
JSON, a max age that isn't a number) are refused as `invalid_input`, never
panics across the boundary. The wasm size budget moves 300→350 KB: the
document engine (Yrs' document/update/JSON machinery, the uuid ids) costs
~55 KB optimized, and the budget predates any private-data export.
