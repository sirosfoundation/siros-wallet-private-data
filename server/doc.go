// Package privatedata is the backend side of SIROS wallet private data. It
// checks and stores trusted passkey chain steps and their passkey records
// ([TrustedPasskeyChain]), and checks session permits against the chain
// ([SessionPermits]).
//
// The package does no networking. The backend brings the storage, through
// [TrustedPasskeyChainStorage] and [SessionPermitStorage], and its own HTTP
// handlers. [MapError] and [WriteError] turn the package's errors into HTTP
// responses.
package privatedata
