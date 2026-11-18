# Trusted Passkey Chain - integration

As these libraries evolve this document will change and shift. For now we focus
on the integration of the Trusted Passkey Chain, as it exists right now.

## Overview

The `siros-wallet-private-data` repo is a collection of libraries for managing
the wallet user's data. As has been explained in the rearchitecture proposal,
this will take thae shape of a few libraries:

- `@sirosfoundation/wallet-private-data`: the web library (WebAssembly). Exposes
  `TrustedPasskeyChain`.
- `siros-wallet-private-data-uniffi`: the same API for Android (Kotlin) and iOS
  (Swift), through UniFFI. Pulled in as a Cargo git dependency pinned to a
  `uniffi/vX.Y.Z` tag.
- `github.com/sirosfoundation/wallet-private-data/server`: Go package for the
  backend. Checks and stores chain steps; the backend brings the storage and the
  HTTP handler.

The client side libraries are written in Rust, with a shared
[core](./client/crates/core), that will be used both on web and native. It is
done in such a way where dependencies can be injected into the core, like
[web-crypto.js](./client/crates/web/js/web-crypto.js), that handles crypto
operations with the native browser methods.

The trusted passkey chain logic is implemented in
[client/crates/core/src/trusted_passkey_chain](./client/crates/core/src/trusted_passkey_chain/).

The libraries do no networking or storage. On the client side, it falls on the
app to handle storage like IndexedDB and sending/handling HTTP requests. On the
server side, it falls on the backend to handle storage, API endpoints, auth,
middleware and similar.

The libraries in this repo produce data that can be read by the library on the
other side. How it gets there is the responsibility of the app.

I chose this path so we can favour gradual integration, starting off with the
trusted passkey chain, and add features as we go. I also think we would run into
issues if we tried to let these libraries handle their own networking.

## Examples

Sketches of how the integration could look. Names outside the libraries
(`accountFrom`, `api.put`, `DeviceStore`, ...) stand for whatever the app or
backend already has.

### Backend (Go)

```go
import privatedata "github.com/sirosfoundation/wallet-private-data/server"

// One row per step, unique on (account, n).
type sqlChainStorage struct{ db *sql.DB }

func (s *sqlChainStorage) Steps(
	ctx context.Context,
	account string,
) ([][]byte, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT step FROM chain_steps WHERE account = $1 ORDER BY n`,
		account,
	)
	if err != nil {
		return nil, err
	}

	defer rows.Close()

	var steps [][]byte
	for rows.Next() {
		var step []byte
		if err := rows.Scan(&step); err != nil {
			return nil, err
		}

		steps = append(steps, step)
	}

	return steps, rows.Err()
}

func (s *sqlChainStorage) Append(
	ctx context.Context,
	account string,
	n int,
	step []byte,
) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO chain_steps (account, n, step) VALUES ($1, $2, $3)`,
		account, n, step,
	)

	if isUniqueViolation(err) {
		return privatedata.ErrStepNotNext
	}

	return err
}

var chain = privatedata.NewTrustedPasskeyChain(&sqlChainStorage{db}, logger)

// GET /user/session/private-data/chain
func getChain(w http.ResponseWriter, r *http.Request) {
	steps, err := chain.Steps(r.Context(), accountFrom(r))
	if err != nil {
		privatedata.WriteError(w, r, err)
		return
	}

	writeJSON(w, steps) // [][]byte becomes a list of base64 strings
}

// PUT /user/session/private-data/chain
func putChain(w http.ResponseWriter, r *http.Request) {
	account := accountFrom(r)

	// The first step only comes with account creation.
	steps, err := chain.Steps(r.Context(), account)
	if err != nil {
		privatedata.WriteError(w, r, err)
		return
	}

	if len(steps) == 0 {
		http.Error(w, "no chain for this account", http.StatusForbidden)
		return
	}

	// One byte over the limit, so Append can answer step_too_large.
	const limit = privatedata.ChainStepSizeLimit + 1
	step, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		privatedata.WriteError(w, r, err)
		return
	}

	if err := chain.Append(r.Context(), account, step); err != nil {
		privatedata.WriteError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// In the existing POST /user/register-webauthn-finish handler,
// once the user is created:
if err := chain.Append(ctx, user.UUID, req.FirstChainStep); err != nil {
	// Undo the account creation, then answer with the chain's error.
	privatedata.WriteError(w, r, err)
	return
}
```

### Web (wallet-frontend)

```ts
import init, {
  TrustedPasskeyChain,
} from '@sirosfoundation/wallet-private-data';

// Once, at app start.
await init();

// Signup, in signupWebauthn, once the PRF output is known.
const chain = await TrustedPasskeyChain.create(
  credentialId,
  prfSalt,
  prfOutput,
);

await api.post('/user/register-webauthn-finish', {
  challengeId,
  displayName,
  privateData: serializePrivateData(privateData),
  credential,
  firstChainStep: chain.steps()[0],
});

await rememberHead(chain);

// Login, in loginWebauthn, once the PRF output is known.
async function unlockChain(
  credentialId: Uint8Array,
  prfOutput: Uint8Array,
): Promise<TrustedPasskeyChain> {
  const steps = await fetchChain();
  try {
    const chain = await TrustedPasskeyChain.load(
      steps,
      credentialId,
      prfOutput,
      await rememberedHead(),
    );

    if (chain.rejectedSteps() > 0) {
      // Reading works, writing is blocked. Tell the user.
      const reason = chain.rejectedReason();
      showWarning(`The passkey list couldn't be verified: ${reason}`);
    }

    await rememberHead(chain);

    return chain;
  } catch (error) {
    if (error.code === 'rollback_detected') {
      showError("The server's passkey list is older than this device's.");
    }
    throw error;
  }
}

// Add a passkey, in WebauthnRegistration, once the new passkey's PRF
// output is known.
async function addPasskey(
  chain: TrustedPasskeyChain,
  credentialId: Uint8Array,
  prfSalt: Uint8Array,
  prfOutput: Uint8Array,
) {
  const step = await chain.createNextStepAddingPasskey(
    credentialId,
    prfSalt,
    prfOutput,
  );
  try {
    await api.put('/user/session/private-data/chain', step, {
      headers: { 'Content-Type': 'application/cbor' },
    });
  } catch (error) {
    const code = error.response?.data?.error;
    if (code === 'prev_mismatch') {
      // Another device changed the list first.
      throw new ReauthenticateError();
    }

    // A retry of a step the backend already saved counts as success.
    if (code !== 'step_already_appended') {
      throw error;
    }
  }
  await confirm(chain, step);
  await rememberHead(chain);
}

// The change only counts once the backend's chain ends with our step.
async function confirm(chain: TrustedPasskeyChain, step: Uint8Array) {
  const fetched = await fetchChain();
  const known = chain.steps();
  const lost =
    fetched.length < known.length ||
    known.some((s, i) => !equal(s, fetched[i]));

  if (lost) {
    throw new Error('rollback detected');
  }

  if (!equal(fetched.at(-1), step)) {
    throw new ReauthenticateError();
  }

  for (const s of fetched.slice(known.length)) {
    await chain.append(s);
  }
}

async function fetchChain(): Promise<Uint8Array[]> {
  const response = await api.get('/user/session/private-data/chain');
  return response.data.map(fromBase64);
}

// Signing data, e.g. the wallet container.
const { signature, credentialId, stepHash } = await chain.sign(data);
const ok = await chain.verify(data, signature, credentialId, stepHash);
```

### Android (Kotlin)

```kotlin
import uniffi.siros_wallet_private_data_uniffi.TrustedPasskeyChain
import uniffi.siros_wallet_private_data_uniffi.UniffiException

class PasskeyChainRepository(
	private val api: WalletApi,
	private val store: DeviceStore,
) {
	private var chain: TrustedPasskeyChain? = null

	// The UniFFI calls block, so they run off the main thread.
	suspend fun register(passkey: NewPasskey): ByteArray =
		withContext(Dispatchers.Default) {
			val created = TrustedPasskeyChain.create(
				passkey.credentialId,
				passkey.prfInput,
				passkey.prfOutput,
			)
			chain = created
			store.lastStep = created.headHash()
			created.steps().first() // sent with register-webauthn-finish
		}

	suspend fun unlock(credentialId: ByteArray, prfOutput: ByteArray) =
		withContext(Dispatchers.Default) {
			val steps = api.getChain()
			val loaded = try {
				TrustedPasskeyChain.load(
					steps,
					credentialId,
					prfOutput,
					store.lastStep,
				)
			} catch (e: UniffiException.Failed) {
				when (e.code) {
					"rollback_detected" -> throw RollbackException()
					"passkey_not_trusted" -> throw RemovedException()
					else -> throw e
				}
			}
			if (loaded.rejectedSteps() > 0uL) {
				// Reading works, writing is blocked.
				val reason = loaded.rejectedReason()
				warnings.emit("The passkey list couldn't be verified: $reason")
			}
			chain = loaded
			store.lastStep = loaded.headHash()
		}

	suspend fun addPasskey(passkey: NewPasskey) =
		withContext(Dispatchers.Default) {
			val current = checkNotNull(chain)
			val step = current.createNextStepAddingPasskey(
				passkey.credentialId,
				passkey.prfInput,
				passkey.prfOutput,
			)
			when (api.putChainStep(step)) {
				is PutResult.Ok, is PutResult.AlreadyAppended -> Unit
				is PutResult.PrevMismatch -> throw ReauthenticateException()
			}
			val fetched = api.getChain()
			val known = current.steps()
			val kept = fetched.size >= known.size &&
				known.indices.all { known[it].contentEquals(fetched[it]) }
			check(kept) { "rollback detected" }
			if (!fetched.last().contentEquals(step)) {
				throw ReauthenticateException()
			}
			fetched.drop(known.size).forEach { current.append(it) }
			store.lastStep = current.headHash()
		}

	suspend fun sign(data: ByteArray): DataSignature =
		withContext(Dispatchers.Default) { checkNotNull(chain).sign(data) }
}
```
