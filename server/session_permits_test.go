package privatedata

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	cbor "github.com/fxamacker/cbor/v2"
	cose "github.com/veraison/go-cose"
)

func TestAddPermitStoresAValidPermit(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	permit := permitFrom(t, alice, nil)

	if err := permits.AddPermit(t.Context(), account, permit); err != nil {
		t.Fatalf("AddPermit: %v", err)
	}

	stored := storedPermits(storage, account)
	if len(stored) != 1 {
		t.Fatalf("got %d stored permits, want 1", len(stored))
	}
	if !bytes.Equal(stored[0].data, permit) {
		t.Fatal("stored bytes differ from the uploaded permit")
	}
	if stored[0].hash != hashOfPermit(t, permit).String() {
		t.Fatalf("stored under %q, want the hash of what the passkey signed", stored[0].hash)
	}
	if stored[0].expiresAt != expiresAtOf(t, permit) {
		t.Fatalf("stored expiry %d, want %d", stored[0].expiresAt, expiresAtOf(t, permit))
	}
}

func TestAddPermitStoresUnderTheHashOfWhatWasSignedNotTheWholePermit(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	permit := permitFrom(t, alice, nil)

	if err := permits.AddPermit(t.Context(), account, permit); err != nil {
		t.Fatalf("AddPermit: %v", err)
	}

	whole := NewHash(permit)
	stored := storedPermits(storage, account)[0]
	if stored.hash == whole.String() {
		t.Fatal("stored under the hash of the whole permit, want the hash of what was signed")
	}
	if _, err := ParseHashString(stored.hash); err != nil {
		t.Fatalf("hash %q isn't a hash's text form: %v", stored.hash, err)
	}
}

// An ECDSA signature can change without the key, so a permit signed again is
// still the same permit.
func TestAddPermitTreatsAResignedPermitAsTheSamePermit(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	claims := marshal(t, permitClaimsFor(alice.id, newSessionKeys(t), inAnHour()))
	first := signedPermit(t, alice.key, permitProtected(), claims)
	second := signedPermit(t, alice.key, permitProtected(), claims)
	if bytes.Equal(first, second) {
		t.Fatal("want two different signatures")
	}

	mustAddPermits(t, permits, account, first, second)

	if got := len(storedPermits(storage, account)); got != 1 {
		t.Fatalf("got %d stored permits, want 1", got)
	}
}

func TestAddPermitAcceptsAPasskeyThatJoinedInTheLastStep(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	first := chainOf(t, alice)
	second := signedStep(t, linked(t, first, alice, bob), alice.signer(), bob.signer())
	permits, storage := permitsWith(first, second)

	if err := permits.AddPermit(t.Context(), account, permitFrom(t, bob, nil)); err != nil {
		t.Fatalf("AddPermit: %v", err)
	}
	if len(storedPermits(storage, account)) != 1 {
		t.Fatal("bob's permit wasn't stored")
	}
}

func TestAddPermitRejectsAPasskeyRemovedInTheLastStep(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	first := signedStep(t, bodyBytes(t, nil, alice, bob), alice.signer(), bob.signer())
	second := signedStep(t, linked(t, first, alice), alice.signer())
	permits, storage := permitsWith(first, second)

	err := permits.AddPermit(t.Context(), account, permitFrom(t, bob, nil))

	if !errors.Is(err, ErrPermitNotTrusted) {
		t.Fatalf("got %v, want %v", err, ErrPermitNotTrusted)
	}
	assertNoPermitsStored(t, storage, account)
}

func TestAddPermitOnlyReadsTheLastStep(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith([]byte("corrupt earlier step"), chainOf(t, alice))

	if err := permits.AddPermit(t.Context(), account, permitFrom(t, alice, nil)); err != nil {
		t.Fatalf("AddPermit: %v", err)
	}
	if len(storedPermits(storage, account)) != 1 {
		t.Fatal("permit wasn't stored")
	}
}

func TestAddPermitAcceptsAPermitAtTheSizeLimit(t *testing.T) {
	alice := newTestPasskey("alice")
	permit := permitOfSize(t, alice, PermitSizeLimit)
	permits, storage := permitsWith(chainOf(t, alice))

	if err := permits.AddPermit(t.Context(), account, permit); err != nil {
		t.Fatalf("AddPermit: %v", err)
	}
	if len(storedPermits(storage, account)) != 1 {
		t.Fatal("permit at the size limit wasn't stored")
	}
}

func TestAddPermitRejectsAPermitOneByteOverTheSizeLimit(t *testing.T) {
	alice := newTestPasskey("alice")
	permit := permitOfSize(t, alice, PermitSizeLimit+1)
	permits, storage := permitsWith(chainOf(t, alice))

	err := permits.AddPermit(t.Context(), account, permit)

	if !errors.Is(err, ErrPermitTooLarge) {
		t.Fatalf("got %v, want %v", err, ErrPermitTooLarge)
	}
	assertNoPermitsStored(t, storage, account)
}

func TestAddPermitAcceptsAnExpiryJustInsideTheMaxLifetime(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	permit := permitFrom(t, alice, func(c map[int64]any) {
		c[claimExp] = time.Now().Add(PermitMaxLifeTime - time.Minute).Unix()
	})

	if err := permits.AddPermit(t.Context(), account, permit); err != nil {
		t.Fatalf("AddPermit: %v", err)
	}
	if len(storedPermits(storage, account)) != 1 {
		t.Fatal("permit wasn't stored")
	}
}

func TestAddPermitRejectsInvalidPermits(t *testing.T) {
	alice := newTestPasskey("alice")
	stranger := newTestPasskey("stranger")
	keys := newSessionKeys(t)
	valid := permitFrom(t, alice, nil)
	validClaims := marshal(t, permitClaimsFor(alice.id, keys, inAnHour()))
	header := map[int64]any{
		cose.HeaderLabelAlgorithm: int64(cose.AlgorithmES384),
		cose.HeaderLabelType:      TypPermitV1,
	}

	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	p256Point, err := p256.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("p-256 point: %v", err)
	}
	der, err := ecdsa.SignASN1(rand.Reader, alice.key, make([]byte, 48))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	withTyp := func(typ any) []byte {
		protected := permitProtected()
		if typ == nil {
			delete(protected, cose.HeaderLabelType)
		} else {
			protected[cose.HeaderLabelType] = typ
		}
		return signedPermit(t, alice.key, protected, validClaims)
	}
	withSigningKey := func(key any) []byte {
		return permitFrom(t, alice, func(c map[int64]any) {
			c[claimCnf] = map[int64]any{1: key}
		})
	}
	withRecipientKey := func(key any) []byte {
		return permitFrom(t, alice, func(c map[int64]any) {
			c[claimRecipientKey] = key
		})
	}
	withSig := func(sig []byte) []byte {
		return editPermit(t, valid, func(m *cose.Sign1Message) {
			m.Signature = sig
		})
	}
	changedSig := bytes.Clone(parsePermit1(t, valid).Signature)
	changedSig[len(changedSig)-1] ^= 1

	cases := []struct {
		name   string
		permit []byte
		want   error
	}{
		{"too large", bytes.Repeat([]byte("x"), PermitSizeLimit+1), ErrPermitTooLarge},
		{"empty", []byte{}, ErrPermitUnmarshal},
		{"not cbor", []byte("not a permit"), ErrPermitUnmarshal},
		{"cbor but not a permit", marshal(t, 42), ErrPermitUnmarshal},
		{"cbor null", []byte{0xf6}, ErrPermitUnmarshal},
		{"truncated", valid[:len(valid)-1], ErrPermitUnmarshal},
		{"trailing bytes", append(bytes.Clone(valid), 0), ErrPermitUnmarshal},
		{"untagged", valid[1:], ErrPermitUnmarshal},
		{"under the COSE_Encrypt0 tag", append([]byte{0xd0}, valid[1:]...), ErrPermitUnmarshal},
		{"a step instead of a permit", chainOf(t, alice), ErrPermitUnmarshal},
		{"no typ", withTyp(nil), ErrPermitUnmarshal},
		{"step typ", withTyp(TypStepV1), ErrPermitUnmarshal},
		{"typ is a number", withTyp(uint64(1)), ErrPermitUnmarshal},
		{"same version, written differently", withTyp("application/wallet-session-permit+cwt;v=1"), ErrPermitUnmarshal},
		{"version 0", withTyp("application/wallet-session-permit+cwt; v=0"), ErrPermitUnsupportedVersion},
		{"version 2", withTyp("application/wallet-session-permit+cwt; v=2"), ErrPermitUnsupportedVersion},
		{"no alg", rawPermit(t, withParam(header, cose.HeaderLabelAlgorithm, nil), validClaims, make([]byte, 96)), ErrPermitUnmarshal},
		{"alg isn't allowed", signedPermit(t, p256, cose.ProtectedHeader{
			cose.HeaderLabelAlgorithm: cose.AlgorithmES256,
			cose.HeaderLabelType:      TypPermitV1,
		}, validClaims), ErrPermitUnmarshal},
		{"detached claims", rawPermit(t, header, nil, make([]byte, 96)), ErrPermitUnmarshal},
		{"empty signature", rawPermit(t, header, validClaims, []byte{}), ErrPermitUnmarshal},
		{"claims aren't cbor", signedPermit(t, alice.key, permitProtected(), []byte{0xff}), ErrPermitDataUnmarshal},
		{"claims aren't a map", signedPermit(t, alice.key, permitProtected(), marshal(t, 42)), ErrPermitDataUnmarshal},
		{"an extra claim", permitFrom(t, alice, func(c map[int64]any) {
			c[2] = "subject"
		}), ErrPermitDataUnmarshal},
		{"a claim under a text key", signedPermit(t, alice.key, permitProtected(), rawMap(t,
			claimIss, base64.RawURLEncoding.EncodeToString(alice.id),
			claimExp, inAnHour(),
			claimCnf, map[int64]any{1: keys.signing},
			claimRecipientKey, keys.recipient,
			"version", 1,
		)), ErrPermitDataUnmarshal},
		{"a claim twice", signedPermit(t, alice.key, permitProtected(), rawMap(t,
			claimIss, base64.RawURLEncoding.EncodeToString(alice.id),
			claimIss, base64.RawURLEncoding.EncodeToString(alice.id),
			claimExp, inAnHour(),
			claimCnf, map[int64]any{1: keys.signing},
			claimRecipientKey, keys.recipient,
		)), ErrPermitDataUnmarshal},
		{"no iss", permitFrom(t, alice, func(c map[int64]any) {
			delete(c, claimIss)
		}), ErrPermitDataUnmarshal},
		{"empty iss", permitFrom(t, alice, func(c map[int64]any) {
			c[claimIss] = ""
		}), ErrPermitDataUnmarshal},
		{"iss as bytes", permitFrom(t, alice, func(c map[int64]any) {
			c[claimIss] = alice.id
		}), ErrPermitDataUnmarshal},
		{"iss with padding", permitFrom(t, alice, func(c map[int64]any) {
			c[claimIss] = base64.URLEncoding.EncodeToString(alice.id)
		}), ErrPermitDataUnmarshal},
		{"iss in standard base64", permitFrom(t, alice, func(c map[int64]any) {
			c[claimIss] = base64.RawStdEncoding.EncodeToString([]byte{0xfb, 0xff, 0xbf})
		}), ErrPermitDataUnmarshal},
		{"no cnf", permitFrom(t, alice, func(c map[int64]any) {
			delete(c, claimCnf)
		}), ErrPermitDataUnmarshal},
		{"cnf isn't a map", permitFrom(t, alice, func(c map[int64]any) {
			c[claimCnf] = []byte("key")
		}), ErrPermitDataUnmarshal},
		{"cnf with an extra entry", permitFrom(t, alice, func(c map[int64]any) {
			c[claimCnf] = map[int64]any{1: keys.signing, 2: "extra"}
		}), ErrPermitDataUnmarshal},
		{"no recipient key", permitFrom(t, alice, func(c map[int64]any) {
			delete(c, claimRecipientKey)
		}), ErrPermitDataUnmarshal},
		{"exp is text", permitFrom(t, alice, func(c map[int64]any) {
			c[claimExp] = "tomorrow"
		}), ErrPermitDataUnmarshal},
		{"exp has a fraction", permitFrom(t, alice, func(c map[int64]any) {
			c[claimExp] = float64(inAnHour()) + 0.5
		}), ErrPermitDataUnmarshal},
		{"exp overflows int64", permitFrom(t, alice, func(c map[int64]any) {
			c[claimExp] = uint64(math.MaxUint64)
		}), ErrPermitDataUnmarshal},
		{"expired", permitFrom(t, alice, func(c map[int64]any) {
			c[claimExp] = anHourAgo()
		}), ErrPermitExpired},
		{"no exp", permitFrom(t, alice, func(c map[int64]any) {
			delete(c, claimExp)
		}), ErrPermitExpired},
		{"negative exp", permitFrom(t, alice, func(c map[int64]any) {
			c[claimExp] = int64(-1)
		}), ErrPermitExpired},
		{"expires after the max lifetime", permitFrom(t, alice, func(c map[int64]any) {
			c[claimExp] = time.Now().Add(PermitMaxLifeTime + time.Hour).Unix()
		}), ErrPermitTooLongLived},
		{"signing key isn't a COSE_Key", withSigningKey([]byte("garbage")), ErrPermitBadKey},
		{"signing key without an alg", withSigningKey(withParam(keys.signing, keyLabelAlg, nil)), ErrPermitBadKey},
		{"signing key with an alg that isn't allowed", withSigningKey(withParam(keys.signing, keyLabelAlg, int64(cose.AlgorithmES256))), ErrPermitBadKey},
		{"signing key with a recipient alg", withSigningKey(withParam(keys.signing, keyLabelAlg, int64(algHPKE1KE))), ErrPermitBadKey},
		{"signing key on a curve that isn't allowed", withSigningKey(ec2KeyMap(cose.AlgorithmES384, coseCurveP256, p256Point.Bytes())), ErrPermitBadKey},
		{"signing key off its curve", withSigningKey(withParam(keys.signing, keyLabelX, bytes.Repeat([]byte{1}, 48))), ErrPermitBadKey},
		{"signing key compressed", withSigningKey(withParam(keys.signing, keyLabelY, true)), ErrPermitBadKey},
		{"signing key carries its private part", withSigningKey(withParam(keys.signing, keyLabelD, make([]byte, 48))), ErrPermitBadKey},
		{"recipient key isn't a COSE_Key", withRecipientKey([]byte("garbage")), ErrPermitBadKey},
		{"recipient key without an alg", withRecipientKey(withParam(keys.recipient, keyLabelAlg, nil)), ErrPermitBadKey},
		{"recipient key with a signing alg", withRecipientKey(withParam(keys.recipient, keyLabelAlg, int64(cose.AlgorithmES384))), ErrPermitBadKey},
		{"recipient key off its curve", withRecipientKey(withParam(keys.recipient, keyLabelX, bytes.Repeat([]byte{1}, 48))), ErrPermitBadKey},
		{"recipient key compressed", withRecipientKey(withParam(keys.recipient, keyLabelY, true)), ErrPermitBadKey},
		{"recipient key carries its private part", withRecipientKey(withParam(keys.recipient, keyLabelD, make([]byte, 48))), ErrPermitBadKey},
		{"signed by a passkey not in the chain", permitFrom(t, stranger, nil), ErrPermitNotTrusted},
		{"claims a trusted id but signed by another key", permitFrom(t, stranger, func(c map[int64]any) {
			c[claimIss] = base64.RawURLEncoding.EncodeToString(alice.id)
		}), ErrPermitBadSignature},
		{"claims changed after signing", editPermit(t, valid, func(m *cose.Sign1Message) {
			m.Payload = marshal(t, permitClaimsFor(alice.id, newSessionKeys(t), inAnHour()))
		}), ErrPermitBadSignature},
		{"header added after signing", editPermit(t, valid, func(m *cose.Sign1Message) {
			m.Headers.Protected[cose.HeaderLabelKeyID] = alice.id
			m.Headers.RawProtected = nil
		}), ErrPermitBadSignature},
		{"signature changed", withSig(changedSig), ErrPermitBadSignature},
		{"signature is all zeros", withSig(make([]byte, 96)), ErrPermitBadSignature},
		{"signature one byte short", withSig(changedSig[:95]), ErrPermitBadSignature},
		{"signature one byte long", withSig(append(bytes.Clone(changedSig), 0)), ErrPermitBadSignature},
		{"signature is DER", withSig(der), ErrPermitBadSignature},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			permits, storage := permitsWith(chainOf(t, alice))

			err := permits.AddPermit(t.Context(), account, tc.permit)

			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if status, _ := MapError(err); status >= 500 {
				t.Fatalf("client error answered with %d", status)
			}
			assertNoPermitsStored(t, storage, account)
		})
	}
}

func TestAddPermitRejectsAnAccountWithoutAChain(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith()

	err := permits.AddPermit(t.Context(), account, permitFrom(t, alice, nil))

	if !errors.Is(err, ErrPermitNoChain) {
		t.Fatalf("got %v, want %v", err, ErrPermitNoChain)
	}
	assertNoPermitsStored(t, storage, account)
}

func TestAddPermitKeepsAccountsSeparate(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	permits, storage := permitsWith(chainOf(t, alice))
	chain := permits.chain.storage.(*memoryStorage)
	chain.put("bob-account", chainOf(t, bob))

	err := permits.AddPermit(t.Context(), "bob-account", permitFrom(t, alice, nil))

	if !errors.Is(err, ErrPermitNotTrusted) {
		t.Fatalf("got %v, want %v", err, ErrPermitNotTrusted)
	}
	assertNoPermitsStored(t, storage, "bob-account")
	assertNoPermitsStored(t, storage, account)
}

func TestAddPermitReportsChainReadFailure(t *testing.T) {
	alice := newTestPasskey("alice")
	storageErr := errors.New("disk on fire")
	chain := NewTrustedPasskeyChain(&brokenStorage{stepsErr: storageErr}, nil)
	storage := newMemoryPermitStorage()
	permits := NewSessionPermits(storage, chain, nil)

	err := permits.AddPermit(t.Context(), account, permitFrom(t, alice, nil))

	if !errors.Is(err, ErrCouldntGetSteps) || !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v wrapping %v", err, ErrCouldntGetSteps, storageErr)
	}
	if status, _ := MapError(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
	assertNoPermitsStored(t, storage, account)
}

func TestAddPermitReportsPasskeyRecordReadFailure(t *testing.T) {
	alice := newTestPasskey("alice")
	storageErr := errors.New("disk on fire")
	chainStorage := &memoryStorage{steps: map[string][][]byte{}, records: map[string][][]byte{}}
	chainStorage.put(account, chainOf(t, alice))
	chain := NewTrustedPasskeyChain(&recordsFailing{chainStorage, storageErr}, nil)
	storage := newMemoryPermitStorage()
	permits := NewSessionPermits(storage, chain, nil)

	err := permits.AddPermit(t.Context(), account, permitFrom(t, alice, nil))

	if !errors.Is(err, ErrCouldntGetPasskeyRecords) || !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v wrapping %v", err, ErrCouldntGetPasskeyRecords, storageErr)
	}
	if status, _ := MapError(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
	assertNoPermitsStored(t, storage, account)
}

func TestAddPermitChecksThePermitBeforeReadingTheChain(t *testing.T) {
	alice := newTestPasskey("alice")
	chain := NewTrustedPasskeyChain(&brokenStorage{stepsErr: errors.New("disk on fire")}, nil)
	permits := NewSessionPermits(newMemoryPermitStorage(), chain, nil)
	expired := permitFrom(t, alice, func(c map[int64]any) {
		c[claimExp] = anHourAgo()
	})

	err := permits.AddPermit(t.Context(), account, expired)

	if !errors.Is(err, ErrPermitExpired) {
		t.Fatalf("got %v, want %v", err, ErrPermitExpired)
	}
}

func TestAddPermitReportsACorruptLastStep(t *testing.T) {
	alice := newTestPasskey("alice")
	brokenKey := alice.with(func(e map[string]any) {
		e["chain_signing_key"] = []byte("garbage")
	})
	cases := map[string][]byte{
		"step isn't cbor":         []byte("corrupt"),
		"step body isn't cbor":    signedStep(t, []byte("corrupt"), alice.signer()),
		"step lists a broken key": signedStep(t, bodyBytes(t, nil, brokenKey), alice.signer()),
		"step lists a record that isn't stored": signedStep(t, bodyWith(t, nil, func(b map[string]any) {
			b["passkey_records"] = []any{NewHash([]byte("no such record"))}
		}), alice.signer()),
	}

	for name, step := range cases {
		t.Run(name, func(t *testing.T) {
			permits, storage := permitsWith(chainOf(t, alice), step)

			err := permits.AddPermit(t.Context(), account, permitFrom(t, alice, nil))

			if !errors.Is(err, ErrStoredStepCorrupt) {
				t.Fatalf("got %v, want %v", err, ErrStoredStepCorrupt)
			}
			if status, _ := MapError(err); status != http.StatusInternalServerError {
				t.Fatalf("got status %d, want 500", status)
			}
			assertNoPermitsStored(t, storage, account)
		})
	}
}

func TestAddPermitReportsStorageWriteFailure(t *testing.T) {
	alice := newTestPasskey("alice")
	storageErr := errors.New("disk full")
	chain, _ := chainWith(chainOf(t, alice))
	storage := &failingPermitStorage{memoryPermitStorage: newMemoryPermitStorage(), storeErr: storageErr}
	permits := NewSessionPermits(storage, chain, nil)

	err := permits.AddPermit(t.Context(), account, permitFrom(t, alice, nil))

	if !errors.Is(err, ErrCouldntStorePermit) || !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v wrapping %v", err, ErrCouldntStorePermit, storageErr)
	}
	if status, _ := MapError(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
}

func TestAddPermitStoresARetriedPermitUnderTheSameHash(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	permit := permitFrom(t, alice, nil)

	for i := range 2 {
		if err := permits.AddPermit(t.Context(), account, permit); err != nil {
			t.Fatalf("AddPermit %d: %v", i, err)
		}
	}

	if got := len(storedPermits(storage, account)); got != 1 {
		t.Fatalf("got %d stored permits, want 1", got)
	}
}

func TestAddPermitStoresSeveralPermitsForOnePasskey(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	first := permitFrom(t, alice, nil)
	second := permitFrom(t, alice, nil)

	mustAddPermits(t, permits, account, first, second)

	stored := storedPermits(storage, account)
	if len(stored) != 2 {
		t.Fatalf("got %d stored permits, want 2", len(stored))
	}
	if stored[0].hash == stored[1].hash {
		t.Fatal("two permits stored under the same hash")
	}
}

func TestAddPermitHandlesConcurrentUploads(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	const uploads = 20
	all := make([][]byte, uploads)
	for i := range all {
		all[i] = permitFrom(t, alice, nil)
	}

	var wg sync.WaitGroup
	errs := make(chan error, uploads)
	for _, permit := range all {
		wg.Go(func() {
			errs <- permits.AddPermit(t.Context(), account, permit)
		})
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("AddPermit: %v", err)
		}
	}
	if got := len(storedPermits(storage, account)); got != uploads {
		t.Fatalf("got %d stored permits, want %d", got, uploads)
	}
}

func TestAllValidPermitsIsEmptyForANewAccount(t *testing.T) {
	permits, _ := permitsWith()

	got, err := permits.AllValidPermits(t.Context(), account)

	if err != nil {
		t.Fatalf("AllValidPermits: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %d permits, want 0", len(got))
	}
}

func TestAllValidPermitsReturnsTheUploadedBytes(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, _ := permitsWith(chainOf(t, alice))
	first := permitFrom(t, alice, nil)
	second := permitFrom(t, alice, nil)
	mustAddPermits(t, permits, account, first, second)

	got, err := permits.AllValidPermits(t.Context(), account)

	if err != nil {
		t.Fatalf("AllValidPermits: %v", err)
	}
	if len(got) != 2 || !bytes.Equal(got[0], first) || !bytes.Equal(got[1], second) {
		t.Fatal("didn't get back exactly the uploaded permits")
	}
}

func TestAllValidPermitsDropsAndDeletesExpiredPermits(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	valid := permitFrom(t, alice, nil)
	mustAddPermits(t, permits, account, valid)
	expired := storeExpiredPermit(t, storage, alice)

	got, err := permits.AllValidPermits(t.Context(), account)

	if err != nil {
		t.Fatalf("AllValidPermits: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], valid) {
		t.Fatal("want only the valid permit")
	}
	for _, p := range storedPermits(storage, account) {
		if p.hash == hashOfPermit(t, expired).String() {
			t.Fatal("expired permit is still stored")
		}
	}
	if got := len(storedPermits(storage, account)); got != 1 {
		t.Fatalf("got %d stored permits, want 1", got)
	}
}

func TestAllValidPermitsReturnsRemovedPasskeysPermitsUntilTheyExpire(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	first := signedStep(t, bodyBytes(t, nil, alice, bob), alice.signer(), bob.signer())
	permits, _ := permitsWith(first)
	bobs := permitFrom(t, bob, nil)
	mustAddPermits(t, permits, account, bobs)
	chain := permits.chain.storage.(*memoryStorage)
	chain.put(account, signedStep(t, linked(t, first, alice), alice.signer()))

	got, err := permits.AllValidPermits(t.Context(), account)

	if err != nil {
		t.Fatalf("AllValidPermits: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], bobs) {
		t.Fatal("want bob's permit until it expires; writers check the chain")
	}
}

func TestAllValidPermitsSkipsAndLogsCorruptStoredPermits(t *testing.T) {
	alice := newTestPasskey("alice")
	chain, _ := chainWith(chainOf(t, alice))
	storage := newMemoryPermitStorage()
	logger, logs := bufferLogger()
	permits := NewSessionPermits(storage, chain, logger)
	valid := permitFrom(t, alice, nil)
	mustAddPermits(t, permits, account, valid)
	storage.put(account, "corrupt", inAnHour(), []byte("corrupt"))
	storage.put(account, "corrupt-claims", inAnHour(),
		signedPermit(t, alice.key, permitProtected(), []byte("corrupt")))

	got, err := permits.AllValidPermits(t.Context(), account)

	if err != nil {
		t.Fatalf("AllValidPermits: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], valid) {
		t.Fatal("want only the valid permit")
	}
	if got := len(storedPermits(storage, account)); got != 3 {
		t.Fatalf("got %d stored permits, want 3: corrupt ones aren't deleted", got)
	}
	if got := bytes.Count(logs.Bytes(), []byte("stored permit corrupt")); got != 2 {
		t.Fatalf("logged %d corrupt permits, want 2:\n%s", got, logs)
	}
}

func TestAllValidPermitsWorksWithoutALogger(t *testing.T) {
	alice := newTestPasskey("alice")
	chain, _ := chainWith(chainOf(t, alice))
	storage := newMemoryPermitStorage()
	permits := NewSessionPermits(storage, chain, nil)
	storage.put(account, "corrupt", inAnHour(), []byte("corrupt"))

	if _, err := permits.AllValidPermits(t.Context(), account); err != nil {
		t.Fatalf("AllValidPermits: %v", err)
	}
}

func TestAllValidPermitsReportsStorageReadFailure(t *testing.T) {
	storageErr := errors.New("disk on fire")
	chain, _ := chainWith()
	storage := &failingPermitStorage{memoryPermitStorage: newMemoryPermitStorage(), allErr: storageErr}
	permits := NewSessionPermits(storage, chain, nil)

	_, err := permits.AllValidPermits(t.Context(), account)

	if !errors.Is(err, ErrCouldntGetPermits) || !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v wrapping %v", err, ErrCouldntGetPermits, storageErr)
	}
	if status, _ := MapError(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
}

func TestAllValidPermitsStillAnswersWhenDeletingExpiredOnesFails(t *testing.T) {
	alice := newTestPasskey("alice")
	chain, _ := chainWith(chainOf(t, alice))
	storage := &failingPermitStorage{
		memoryPermitStorage: newMemoryPermitStorage(),
		deleteErr:           errors.New("disk full"),
	}
	logger, logs := bufferLogger()
	permits := NewSessionPermits(storage, chain, logger)
	valid := permitFrom(t, alice, nil)
	mustAddPermits(t, permits, account, valid)
	storeExpiredPermit(t, storage.memoryPermitStorage, alice)

	got, err := permits.AllValidPermits(t.Context(), account)

	if err != nil {
		t.Fatalf("AllValidPermits: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], valid) {
		t.Fatal("want only the valid permit")
	}
	if !bytes.Contains(logs.Bytes(), []byte("failed to delete expired permit")) {
		t.Fatalf("failed delete wasn't logged:\n%s", logs)
	}
}

func TestAllValidPermitsKeepsAccountsSeparate(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, _ := permitsWith(chainOf(t, alice))
	mustAddPermits(t, permits, account, permitFrom(t, alice, nil))

	got, err := permits.AllValidPermits(t.Context(), "someone-else")

	if err != nil {
		t.Fatalf("AllValidPermits: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %d permits for another account, want 0", len(got))
	}
}

func TestDeletePermitDeletesByThePermitHash(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	permit := permitFrom(t, alice, nil)
	mustAddPermits(t, permits, account, permit)

	if err := permits.DeletePermit(t.Context(), account, hashOfPermit(t, permit)); err != nil {
		t.Fatalf("DeletePermit: %v", err)
	}
	assertNoPermitsStored(t, storage, account)
}

func TestDeletePermitLeavesOtherPermits(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	deleted := permitFrom(t, alice, nil)
	kept := permitFrom(t, alice, nil)
	mustAddPermits(t, permits, account, deleted, kept)

	if err := permits.DeletePermit(t.Context(), account, hashOfPermit(t, deleted)); err != nil {
		t.Fatalf("DeletePermit: %v", err)
	}

	stored := storedPermits(storage, account)
	if len(stored) != 1 || !bytes.Equal(stored[0].data, kept) {
		t.Fatal("want only the other permit left")
	}
}

func TestDeletePermitOnlyDeletesFromTheGivenAccount(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	permit := permitFrom(t, alice, nil)
	mustAddPermits(t, permits, account, permit)

	if err := permits.DeletePermit(t.Context(), "someone-else", hashOfPermit(t, permit)); err != nil {
		t.Fatalf("DeletePermit: %v", err)
	}
	if got := len(storedPermits(storage, account)); got != 1 {
		t.Fatalf("got %d stored permits, want 1", got)
	}
}

func TestDeletePermitReportsStorageFailure(t *testing.T) {
	storageErr := errors.New("disk full")
	chain, _ := chainWith()
	storage := &failingPermitStorage{memoryPermitStorage: newMemoryPermitStorage(), deleteErr: storageErr}
	permits := NewSessionPermits(storage, chain, nil)

	err := permits.DeletePermit(t.Context(), account, NewHash([]byte("anything")))

	if !errors.Is(err, ErrCouldntDeletePermit) || !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v wrapping %v", err, ErrCouldntDeletePermit, storageErr)
	}
	if status, _ := MapError(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
}

func TestMapErrorMapsPermitErrors(t *testing.T) {
	cases := []struct {
		err        error
		wantStatus int
		wantCode   string
	}{
		{ErrPermitTooLarge, http.StatusRequestEntityTooLarge, "permit_too_large"},
		{ErrPermitUnmarshal, http.StatusBadRequest, "permit_unreadable"},
		{ErrPermitDataUnmarshal, http.StatusBadRequest, "permit_data_unreadable"},
		{ErrPermitExpired, http.StatusBadRequest, "permit_expired"},
		{ErrPermitTooLongLived, http.StatusBadRequest, "permit_too_long_lived"},
		{ErrPermitNoChain, http.StatusConflict, "permit_no_chain"},
		{ErrPermitNotTrusted, http.StatusBadRequest, "permit_not_trusted"},
		{ErrPermitBadSignature, http.StatusBadRequest, "permit_bad_signature"},
		{ErrPermitBadKey, http.StatusBadRequest, "permit_bad_key"},
		{ErrCouldntGetPermits, http.StatusInternalServerError, "internal_error"},
		{ErrCouldntStorePermit, http.StatusInternalServerError, "internal_error"},
		{ErrCouldntDeletePermit, http.StatusInternalServerError, "internal_error"},
		{fmt.Errorf("wrapped: %w", ErrPermitExpired), http.StatusBadRequest, "permit_expired"},
	}

	for _, tc := range cases {
		t.Run(tc.err.Error(), func(t *testing.T) {
			status, code := MapError(tc.err)
			if status != tc.wantStatus || code != tc.wantCode {
				t.Fatalf("got %d %q, want %d %q", status, code, tc.wantStatus, tc.wantCode)
			}
		})
	}
}

func TestWriteErrorHidesPermitStorageDetails(t *testing.T) {
	for _, err := range []error{ErrCouldntGetPermits, ErrCouldntStorePermit, ErrCouldntDeletePermit} {
		recorder := httptest.NewRecorder()
		_, _ = WriteError(recorder, request(""), fmt.Errorf("%w: disk on fire at /var/db", err))

		if recorder.Code != http.StatusInternalServerError {
			t.Fatalf("%v: got status %d, want 500", err, recorder.Code)
		}
		if bytes.Contains(recorder.Body.Bytes(), []byte("disk")) {
			t.Fatalf("%v: response leaks the error: %q", err, recorder.Body.Bytes())
		}
	}
}

func FuzzAddPermit(f *testing.F) {
	alice := newTestPasskey("alice")
	chainStep := chainOf(f, alice)
	f.Add(permitFrom(f, alice, nil))
	f.Add([]byte{})
	f.Add([]byte("not a permit"))
	f.Add(signedPermit(f, alice.key, permitProtected(), []byte("nope")))
	f.Add(bytes.Repeat([]byte("x"), PermitSizeLimit+1))

	f.Fuzz(func(t *testing.T, permit []byte) {
		permits, storage := permitsWith(chainStep)

		err := permits.AddPermit(t.Context(), account, permit)

		if err != nil {
			if status, _ := MapError(err); status >= 500 {
				t.Fatalf("client input answered with %d: %v", status, err)
			}
			assertNoPermitsStored(t, storage, account)
			return
		}

		stored := storedPermits(storage, account)
		if len(stored) != 1 || !bytes.Equal(stored[0].data, permit) {
			t.Fatal("accepted permit wasn't stored as uploaded")
		}
		var msg cose.Sign1Message
		if err := cbor.Unmarshal(permit, &msg); err != nil {
			t.Fatalf("accepted an unreadable permit: %v", err)
		}
		if typ, _ := headerValue(msg.Headers.Protected, typLabel).(string); typ != TypPermitV1 {
			t.Fatalf("accepted a permit with typ %q", typ)
		}
		verifier, err := cose.NewVerifier(cose.AlgorithmES384, &alice.key.PublicKey)
		if err != nil {
			t.Fatalf("verifier: %v", err)
		}
		if err := msg.Verify(nil, verifier); err != nil {
			t.Fatal("accepted a permit alice didn't sign")
		}
	})
}

type storedPermit struct {
	hash      string
	expiresAt int64
	data      []byte
}

// Keeps insertion order, and replaces a permit stored again under the same hash.
type memoryPermitStorage struct {
	mu      sync.Mutex
	permits map[string][]storedPermit
}

func newMemoryPermitStorage() *memoryPermitStorage {
	return &memoryPermitStorage{permits: map[string][]storedPermit{}}
}

func (s *memoryPermitStorage) All(_ context.Context, acct string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := make([][]byte, len(s.permits[acct]))
	for i, p := range s.permits[acct] {
		all[i] = bytes.Clone(p.data)
	}
	return all, nil
}

func (s *memoryPermitStorage) Store(
	_ context.Context,
	acct string,
	hash string,
	expiresAt int64,
	data []byte,
) error {
	s.put(acct, hash, expiresAt, data)
	return nil
}

func (s *memoryPermitStorage) Delete(_ context.Context, acct string, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.permits[acct][:0]
	for _, p := range s.permits[acct] {
		if p.hash != hash {
			kept = append(kept, p)
		}
	}
	s.permits[acct] = kept
	return nil
}

func (s *memoryPermitStorage) put(acct, hash string, expiresAt int64, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := storedPermit{hash: hash, expiresAt: expiresAt, data: bytes.Clone(data)}
	for i, p := range s.permits[acct] {
		if p.hash == hash {
			s.permits[acct][i] = entry
			return
		}
	}
	s.permits[acct] = append(s.permits[acct], entry)
}

type failingPermitStorage struct {
	*memoryPermitStorage
	allErr    error
	storeErr  error
	deleteErr error
}

func (s *failingPermitStorage) All(ctx context.Context, acct string) ([][]byte, error) {
	if s.allErr != nil {
		return nil, s.allErr
	}
	return s.memoryPermitStorage.All(ctx, acct)
}

func (s *failingPermitStorage) Store(
	ctx context.Context,
	acct string,
	hash string,
	expiresAt int64,
	data []byte,
) error {
	if s.storeErr != nil {
		return s.storeErr
	}
	return s.memoryPermitStorage.Store(ctx, acct, hash, expiresAt, data)
}

func (s *failingPermitStorage) Delete(ctx context.Context, acct string, hash string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.memoryPermitStorage.Delete(ctx, acct, hash)
}

func permitsWith(steps ...[]byte) (*SessionPermits, *memoryPermitStorage) {
	chain, _ := chainWith(steps...)
	storage := newMemoryPermitStorage()
	return NewSessionPermits(storage, chain, slog.New(slog.DiscardHandler)), storage
}

// recordsFailing is chain storage whose steps read fine, but whose records
// can't be read.
type recordsFailing struct {
	*memoryStorage
	err error
}

func (s *recordsFailing) PasskeyRecords(context.Context, string) ([][]byte, error) {
	return nil, s.err
}

func storedPermits(storage *memoryPermitStorage, acct string) []storedPermit {
	storage.mu.Lock()
	defer storage.mu.Unlock()
	return append([]storedPermit{}, storage.permits[acct]...)
}

func assertNoPermitsStored(t testing.TB, storage *memoryPermitStorage, acct string) {
	t.Helper()
	if got := len(storedPermits(storage, acct)); got != 0 {
		t.Fatalf("got %d stored permits for %q, want 0", got, acct)
	}
}

func mustAddPermits(t testing.TB, permits *SessionPermits, acct string, all ...[]byte) {
	t.Helper()
	for i, permit := range all {
		if err := permits.AddPermit(t.Context(), acct, permit); err != nil {
			t.Fatalf("AddPermit %d: %v", i, err)
		}
	}
}

// Stores an expired permit directly, since AddPermit refuses them.
func storeExpiredPermit(t testing.TB, storage *memoryPermitStorage, p *testPasskey) []byte {
	t.Helper()
	expiresAt := anHourAgo()
	permit := permitFrom(t, p, func(c map[int64]any) { c[claimExp] = expiresAt })
	storage.put(account, hashOfPermit(t, permit).String(), expiresAt, permit)
	return permit
}

// CWT claim numbers the client writes. Written out here, so the tests pin
// them.
const (
	claimIss          int64 = 1
	claimExp          int64 = 4
	claimCnf          int64 = 8
	claimRecipientKey int64 = -65537
)

// sessionKeys are a session's public keys, as COSE_Key maps.
type sessionKeys struct {
	signing   map[int64]any
	recipient map[int64]any
}

func newSessionKeys(t testing.TB) sessionKeys {
	t.Helper()
	signing, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	recipient, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate recipient key: %v", err)
	}
	return sessionKeys{
		signing:   signingKeyMap(&signing.PublicKey),
		recipient: recipientKeyMap(recipient.PublicKey()),
	}
}

// permitClaimsFor are the claims the client writes: the passkey as base64url
// iss, exp, the signing key in cnf and the recipient key in a private claim.
func permitClaimsFor(id []byte, keys sessionKeys, expiresAt any) map[int64]any {
	return map[int64]any{
		claimIss:          base64.RawURLEncoding.EncodeToString(id),
		claimExp:          expiresAt,
		claimCnf:          map[int64]any{1: keys.signing},
		claimRecipientKey: keys.recipient,
	}
}

// permitFrom is a permit for fresh session keys, expiring in an hour, signed
// by p. change edits the claims before they're signed.
func permitFrom(t testing.TB, p *testPasskey, change func(map[int64]any)) []byte {
	t.Helper()
	claims := permitClaimsFor(p.id, newSessionKeys(t), inAnHour())
	if change != nil {
		change(claims)
	}
	return signedPermit(t, p.key, permitProtected(), marshal(t, claims))
}

// permitProtected is the protected header the client writes on a permit.
func permitProtected() cose.ProtectedHeader {
	return cose.ProtectedHeader{
		cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
		cose.HeaderLabelType:      TypPermitV1,
	}
}

// signedPermit signs claims as a tagged COSE_Sign1, with the alg protected
// names.
func signedPermit(
	t testing.TB,
	key *ecdsa.PrivateKey,
	protected cose.ProtectedHeader,
	claims []byte,
) []byte {
	t.Helper()
	alg, err := protected.Algorithm()
	if err != nil {
		t.Fatalf("permit alg: %v", err)
	}
	signer, err := cose.NewSigner(alg, key)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	msg := cose.NewSign1Message()
	msg.Headers.Protected = protected
	msg.Payload = claims
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatalf("sign permit: %v", err)
	}
	data, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatalf("encode permit: %v", err)
	}
	return data
}

// rawPermit writes a tagged COSE_Sign1 from parts as given, without signing,
// so tests can write ones go-cose refuses to. A nil payload is detached.
func rawPermit(t testing.TB, protected map[int64]any, payload any, signature []byte) []byte {
	t.Helper()
	return marshal(t, cbor.Tag{Number: 18, Content: []any{
		marshal(t, protected),
		map[int64]any{},
		payload,
		signature,
	}})
}

// A valid permit of exactly size bytes, padded in its unprotected header,
// which isn't signed or read.
func permitOfSize(t testing.TB, p *testPasskey, size int) []byte {
	t.Helper()
	permit := permitFrom(t, p, nil)
	for n := max(0, size-len(permit)-16); n <= size-len(permit); n++ {
		padded := editPermit(t, permit, func(m *cose.Sign1Message) {
			m.Headers.Unprotected = cose.UnprotectedHeader{padLabel: make([]byte, n)}
			m.Headers.RawUnprotected = nil
		})
		if len(padded) == size {
			return padded
		}
	}
	t.Fatalf("could not build a permit of %d bytes", size)
	return nil
}

func parsePermit1(t testing.TB, permit []byte) *cose.Sign1Message {
	t.Helper()
	var msg cose.Sign1Message
	if err := cbor.Unmarshal(permit, &msg); err != nil {
		t.Fatalf("parse permit: %v", err)
	}
	return &msg
}

// editPermit re-encodes a permit after edit. The raw headers are reused
// unless edit clears them, so the signature still covers them.
func editPermit(t testing.TB, permit []byte, edit func(*cose.Sign1Message)) []byte {
	t.Helper()
	msg := parsePermit1(t, permit)
	edit(msg)
	data, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatalf("encode permit: %v", err)
	}
	return data
}

// hashOfPermit is the permit's ID: the hash of its Sig_structure, so of what
// the passkey signed and not the signature. Written out here rather than with
// the server's helper, so the tests pin it.
func hashOfPermit(t testing.TB, permit []byte) Hash {
	t.Helper()
	msg := parsePermit1(t, permit)
	var protected []byte
	if err := cbor.Unmarshal(msg.Headers.RawProtected, &protected); err != nil {
		t.Fatalf("protected header: %v", err)
	}
	return NewHash(marshal(t, []any{"Signature1", protected, []byte{}, msg.Payload}))
}

func expiresAtOf(t testing.TB, permit []byte) int64 {
	t.Helper()
	var claims map[int64]cbor.RawMessage
	if err := cbor.Unmarshal(parsePermit1(t, permit).Payload, &claims); err != nil {
		t.Fatalf("claims: %v", err)
	}
	var exp int64
	if err := cbor.Unmarshal(claims[claimExp], &exp); err != nil {
		t.Fatalf("exp: %v", err)
	}
	return exp
}

func inAnHour() int64 {
	return time.Now().Add(time.Hour).Unix()
}

func anHourAgo() int64 {
	return time.Now().Add(-time.Hour).Unix()
}

func bufferLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}
