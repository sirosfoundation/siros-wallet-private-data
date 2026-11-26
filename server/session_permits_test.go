package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	cbor "github.com/fxamacker/cbor/v2"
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
	if stored[0].hash != hashOf(dataOf(t, permit)) {
		t.Fatalf("stored under %q, want the hash of the permit data", stored[0].hash)
	}
	if stored[0].expiresAt != expiresAtOf(t, permit) {
		t.Fatalf("stored expiry %d, want %d", stored[0].expiresAt, expiresAtOf(t, permit))
	}
}

func TestAddPermitStoresUnderTheHashOfTheDataNotTheWholePermit(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	permit := permitFrom(t, alice, nil)

	if err := permits.AddPermit(t.Context(), account, permit); err != nil {
		t.Fatalf("AddPermit: %v", err)
	}

	whole := sha256.Sum256(permit)
	stored := storedPermits(storage, account)[0]
	if stored.hash == hex.EncodeToString(whole[:]) {
		t.Fatal("stored under the hash of the whole permit, want the hash of its data")
	}
	if len(stored.hash) != 64 || stored.hash != hex.EncodeToString(mustDecodeHex(t, stored.hash)) {
		t.Fatalf("hash %q isn't 64 lowercase hex characters", stored.hash)
	}
}

func TestAddPermitAcceptsAPasskeyThatJoinedInTheLastStep(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	first := signed(t, passkeysBody(t, nil, alice), alice)
	second := signed(t, linkedBody(t, first, alice, bob), alice, bob)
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
	first := signed(t, passkeysBody(t, nil, alice, bob), alice)
	second := signed(t, linkedBody(t, first, alice), alice)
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
	permit := permitFrom(t, alice, func(d map[string]any) {
		d["expires_at"] = time.Now().Add(PermitMaxLifeTime - time.Minute).Unix()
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

	aliceData := marshal(t, permitData(alice.id, newSessionKeys(t), inAnHour()))
	aliceSig := signPermitData(alice.key, PermitSignLabel, aliceData)

	changed := permitData(alice.id, newSessionKeys(t), inAnHour())
	changedData := marshal(t, changed)
	changedSig := signPermitData(alice.key, PermitSignLabel, changedData)
	changed["expires_at"] = changed["expires_at"].(int64) + 1

	otherSigningKey := newSessionKeys(t).signing
	offCurve := append([]byte{0x04}, bytes.Repeat([]byte{0x01}, 64)...)
	compressed := append([]byte{0x02}, otherSigningKey[1:33]...)

	cases := []struct {
		name   string
		permit []byte
		want   error
	}{
		{"too large", bytes.Repeat([]byte("x"), PermitSizeLimit+1), ErrPermitTooLarge},
		{"empty", []byte{}, ErrPermitUnmarshal},
		{"not cbor", []byte("not a permit"), ErrPermitUnmarshal},
		{"cbor but not a map", marshal(t, 42), ErrPermitUnmarshal},
		{"data is not a byte string", marshal(t, map[string]any{"data": 42, "signature": aliceSig}), ErrPermitUnmarshal},
		{"data is not permit data", encodePermit(t, []byte("nope"), aliceSig), ErrPermitDataUnmarshal},
		{"missing version", permitFrom(t, alice, func(d map[string]any) {
			delete(d, "version")
		}), ErrPermitUnsupportedVersion},
		{"version 0", permitFrom(t, alice, func(d map[string]any) {
			d["version"] = 0
		}), ErrPermitUnsupportedVersion},
		{"version 2", permitFrom(t, alice, func(d map[string]any) {
			d["version"] = 2
		}), ErrPermitUnsupportedVersion},
		{"version is text", permitFrom(t, alice, func(d map[string]any) {
			d["version"] = "1"
		}), ErrPermitDataUnmarshal},
		{"expiry overflows int64", permitFrom(t, alice, func(d map[string]any) {
			d["expires_at"] = uint64(math.MaxUint64)
		}), ErrPermitDataUnmarshal},
		{"expiry is text", permitFrom(t, alice, func(d map[string]any) {
			d["expires_at"] = "tomorrow"
		}), ErrPermitDataUnmarshal},
		{"expired", permitFrom(t, alice, func(d map[string]any) {
			d["expires_at"] = anHourAgo()
		}), ErrPermitExpired},
		{"missing expiry", permitFrom(t, alice, func(d map[string]any) {
			delete(d, "expires_at")
		}), ErrPermitExpired},
		{"negative expiry", permitFrom(t, alice, func(d map[string]any) {
			d["expires_at"] = int64(-1)
		}), ErrPermitExpired},
		{"expires after the max lifetime", permitFrom(t, alice, func(d map[string]any) {
			d["expires_at"] = time.Now().Add(PermitMaxLifeTime + time.Hour).Unix()
		}), ErrPermitTooLongLived},
		{"signing key missing", permitFrom(t, alice, func(d map[string]any) {
			delete(d, "signing_public_key")
		}), ErrPermitBadKey},
		{"signing key is garbage", permitFrom(t, alice, func(d map[string]any) {
			d["signing_public_key"] = []byte("garbage")
		}), ErrPermitBadKey},
		{"signing key is off the curve", permitFrom(t, alice, func(d map[string]any) {
			d["signing_public_key"] = offCurve
		}), ErrPermitBadKey},
		{"signing key is compressed", permitFrom(t, alice, func(d map[string]any) {
			d["signing_public_key"] = compressed
		}), ErrPermitBadKey},
		{"signing key is truncated", permitFrom(t, alice, func(d map[string]any) {
			d["signing_public_key"] = otherSigningKey[:64]
		}), ErrPermitBadKey},
		{"ecdh key missing", permitFrom(t, alice, func(d map[string]any) {
			delete(d, "ecdh_public_key")
		}), ErrPermitBadKey},
		{"ecdh key is garbage", permitFrom(t, alice, func(d map[string]any) {
			d["ecdh_public_key"] = []byte("garbage")
		}), ErrPermitBadKey},
		{"ecdh key is off the curve", permitFrom(t, alice, func(d map[string]any) {
			d["ecdh_public_key"] = offCurve
		}), ErrPermitBadKey},
		{"ecdh key is compressed", permitFrom(t, alice, func(d map[string]any) {
			d["ecdh_public_key"] = compressed
		}), ErrPermitBadKey},
		{"ecdh key is the point at infinity", permitFrom(t, alice, func(d map[string]any) {
			d["ecdh_public_key"] = []byte{0x00}
		}), ErrPermitBadKey},
		{"signed by a passkey not in the chain", permitFrom(t, stranger, nil), ErrPermitNotTrusted},
		{"empty credential id", permitFrom(t, alice, func(d map[string]any) {
			d["credential_id"] = []byte{}
		}), ErrPermitNotTrusted},
		{"claims a trusted id but signed by another key", permitFrom(t, stranger, func(d map[string]any) {
			d["credential_id"] = alice.id
		}), ErrPermitBadSignature},
		{"signed without the label", encodePermit(t, aliceData, signPermitData(alice.key, nil, aliceData)), ErrPermitBadSignature},
		{"signed with the step label", encodePermit(t, aliceData, signPermitData(alice.key, StepSignLabel, aliceData)), ErrPermitBadSignature},
		{"data changed after signing", encodePermit(t, marshal(t, changed), changedSig), ErrPermitBadSignature},
		{"signature changed", encodePermit(t, aliceData, flipped(aliceSig)), ErrPermitBadSignature},
		{"signature missing", encodePermit(t, aliceData, nil), ErrPermitBadSignature},
		{"signature too short", encodePermit(t, aliceData, aliceSig[:63]), ErrPermitBadSignature},
		{"signature too long", encodePermit(t, aliceData, append(bytes.Clone(aliceSig), 0)), ErrPermitBadSignature},
		{"signature is all zeros", encodePermit(t, aliceData, make([]byte, 64)), ErrPermitBadSignature},
		{"signature is DER", encodePermit(t, aliceData, signPermitDataDER(alice.key, aliceData)), ErrPermitBadSignature},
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
	chain.steps["bob-account"] = [][]byte{chainOf(t, bob)}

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

func TestAddPermitChecksThePermitBeforeReadingTheChain(t *testing.T) {
	alice := newTestPasskey("alice")
	chain := NewTrustedPasskeyChain(&brokenStorage{stepsErr: errors.New("disk on fire")}, nil)
	permits := NewSessionPermits(newMemoryPermitStorage(), chain, nil)
	expired := permitFrom(t, alice, func(d map[string]any) {
		d["expires_at"] = anHourAgo()
	})

	err := permits.AddPermit(t.Context(), account, expired)

	if !errors.Is(err, ErrPermitExpired) {
		t.Fatalf("got %v, want %v", err, ErrPermitExpired)
	}
}

func TestAddPermitReportsACorruptLastStep(t *testing.T) {
	alice := newTestPasskey("alice")
	cases := map[string][]byte{
		"step isn't cbor":      []byte("corrupt"),
		"step body isn't cbor": packWithSignatures(t, []byte("corrupt"), nil),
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

	for _, permit := range [][]byte{first, second} {
		if err := permits.AddPermit(t.Context(), account, permit); err != nil {
			t.Fatalf("AddPermit: %v", err)
		}
	}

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
		if p.hash == hashOf(dataOf(t, expired)) {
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
	first := signed(t, passkeysBody(t, nil, alice, bob), alice)
	permits, _ := permitsWith(first)
	bobs := permitFrom(t, bob, nil)
	mustAddPermits(t, permits, account, bobs)
	chain := permits.chain.storage.(*memoryStorage)
	chain.steps[account] = append(chain.steps[account], signed(t, linkedBody(t, first, alice), alice))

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
	storage.put(account, "corrupt-data", inAnHour(), encodePermit(t, []byte("corrupt"), nil))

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
	for _, want := range []string{"stored permit corrupt", "stored permit data corrupt"} {
		if !bytes.Contains(logs.Bytes(), []byte(want)) {
			t.Fatalf("log is missing %q:\n%s", want, logs)
		}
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

func TestDeletePermitDeletesByTheHashOfTheData(t *testing.T) {
	alice := newTestPasskey("alice")
	permits, storage := permitsWith(chainOf(t, alice))
	permit := permitFrom(t, alice, nil)
	mustAddPermits(t, permits, account, permit)

	if err := permits.DeletePermit(t.Context(), account, sha256.Sum256(dataOf(t, permit))); err != nil {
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

	if err := permits.DeletePermit(t.Context(), account, sha256.Sum256(dataOf(t, deleted))); err != nil {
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

	if err := permits.DeletePermit(t.Context(), "someone-else", sha256.Sum256(dataOf(t, permit))); err != nil {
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

	err := permits.DeletePermit(t.Context(), account, [32]byte{})

	if !errors.Is(err, ErrCouldntDeletePermit) || !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v wrapping %v", err, ErrCouldntDeletePermit, storageErr)
	}
	if status, _ := MapError(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
}

func TestParsePermitHashReadsLowercaseAndUppercaseHex(t *testing.T) {
	want := sha256.Sum256([]byte("data"))
	lower := hex.EncodeToString(want[:])

	for _, text := range []string{lower, strings.ToUpper(lower)} {
		got, err := ParsePermitHash(text)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if got != want {
			t.Fatalf("%q: got %x, want %x", text, got, want)
		}
	}
}

func TestParsePermitHashRejectsAnythingElse(t *testing.T) {
	valid := hashOf([]byte("data"))
	cases := map[string]string{
		"empty":          "",
		"one byte short": valid[:62],
		"one byte long":  valid + "00",
		"odd length":     valid[:63],
		"not hex":        strings.Repeat("zz", 32),
		"with a prefix":  "0x" + valid[:62],
		"with spaces":    " " + valid[:62] + " ",
		"path traversal": "../" + valid[:58],
	}

	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParsePermitHash(text)
			if !errors.Is(err, ErrPermitHashInvalid) {
				t.Fatalf("got %v, want %v", err, ErrPermitHashInvalid)
			}
		})
	}
}

func TestParsedSessionPermitHashIsTheHexSHA256OfTheData(t *testing.T) {
	permit := ParsedSessionPermit{Data: []byte("data"), Signature: []byte("sig")}
	want := sha256.Sum256([]byte("data"))

	if got := permit.Hash(); got != hex.EncodeToString(want[:]) {
		t.Fatalf("got %q, want %q", got, hex.EncodeToString(want[:]))
	}
}

func TestParsedSessionPermitHashIgnoresTheSignature(t *testing.T) {
	first := ParsedSessionPermit{Data: []byte("data"), Signature: []byte("one")}
	second := ParsedSessionPermit{Data: []byte("data"), Signature: []byte("two")}

	if first.Hash() != second.Hash() {
		t.Fatal("hash changed with the signature")
	}
}

func TestParsedSessionPermitDataExpired(t *testing.T) {
	cases := []struct {
		expiresAt int64
		now       int64
		want      bool
	}{
		{expiresAt: 100, now: 99, want: false},
		{expiresAt: 100, now: 100, want: false},
		{expiresAt: 100, now: 101, want: true},
		{expiresAt: 0, now: 1, want: true},
		{expiresAt: -1, now: 0, want: true},
	}

	for _, tc := range cases {
		t.Run(fmt.Sprintf("%d at %d", tc.expiresAt, tc.now), func(t *testing.T) {
			data := ParsedSessionPermitData{ExpiresAt: tc.expiresAt}
			if got := data.Expired(tc.now); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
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
		{ErrPermitHashInvalid, http.StatusBadRequest, "permit_hash_invalid"},
		{ErrCouldntGetPermits, http.StatusInternalServerError, "internal_error"},
		{ErrCouldntStorePermit, http.StatusInternalServerError, "internal_error"},
		{ErrCouldntDeletePermit, http.StatusInternalServerError, "internal_error"},
		{errBadSignature, http.StatusInternalServerError, "internal_error"},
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
	valid := permitFrom(f, alice, nil)
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte("not a permit"))
	f.Add(encodePermit(f, []byte("nope"), nil))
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
		var parsed ParsedSessionPermit
		if err := cbor.Unmarshal(permit, &parsed); err != nil {
			t.Fatalf("accepted an unreadable permit: %v", err)
		}
		key := Passkey{CredentialId: alice.id, ChainSigningPublicKey: alice.public}
		if err := key.VerifyChainSignature(PermitSignLabel, parsed.Data, parsed.Signature); err != nil {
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
	permit := permitFrom(t, p, func(d map[string]any) { d["expires_at"] = expiresAt })
	storage.put(account, hashOf(dataOf(t, permit)), expiresAt, permit)
	return permit
}

// A one-step chain trusting only p.
func chainOf(t testing.TB, p *testPasskey) []byte {
	t.Helper()
	return signed(t, passkeysBody(t, nil, p), p)
}

type sessionKeys struct {
	signing []byte
	ecdh    []byte
}

func newSessionKeys(t testing.TB) sessionKeys {
	t.Helper()
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	signingPublic, err := signing.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("signing public key: %v", err)
	}
	exchange, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdh key: %v", err)
	}
	return sessionKeys{signing: signingPublic.Bytes(), ecdh: exchange.PublicKey().Bytes()}
}

// The permit data fields, shaped like the Rust client's SessionPermitData.
func permitData(credentialID []byte, keys sessionKeys, expiresAt any) map[string]any {
	return map[string]any{
		"version":            1,
		"credential_id":      credentialID,
		"signing_public_key": keys.signing,
		"ecdh_public_key":    keys.ecdh,
		"expires_at":         expiresAt,
	}
}

// A permit for fresh session keys, expiring in an hour, signed by p with the
// permit label. change edits the data before it's signed.
func permitFrom(t testing.TB, p *testPasskey, change func(map[string]any)) []byte {
	t.Helper()
	data := permitData(p.id, newSessionKeys(t), inAnHour())
	if change != nil {
		change(data)
	}
	dataBytes := marshal(t, data)
	return encodePermit(t, dataBytes, signPermitData(p.key, PermitSignLabel, dataBytes))
}

// A valid permit of exactly size bytes, made by lengthening p's credential ID.
// Build p's chain after calling this.
func permitOfSize(t testing.TB, p *testPasskey, size int) []byte {
	t.Helper()
	keys := newSessionKeys(t)
	expiresAt := inAnHour()
	for n := 1; n <= size; n++ {
		p.id = bytes.Repeat([]byte("a"), n)
		data := marshal(t, permitData(p.id, keys, expiresAt))
		permit := encodePermit(t, data, signPermitData(p.key, PermitSignLabel, data))
		if len(permit) == size {
			return permit
		}
	}
	t.Fatalf("could not build a permit of %d bytes", size)
	return nil
}

func encodePermit(t testing.TB, data, signature []byte) []byte {
	t.Helper()
	return marshal(t, map[string]any{"data": data, "signature": signature})
}

// Signs label || data in the r‖s format the Rust client produces.
func signPermitData(key *ecdsa.PrivateKey, label, data []byte) []byte {
	hash := sha256.Sum256(append(append([]byte{}, label...), data...))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

func signPermitDataDER(key *ecdsa.PrivateKey, data []byte) []byte {
	hash := sha256.Sum256(append(append([]byte{}, PermitSignLabel...), data...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
	if err != nil {
		panic(err)
	}
	return sig
}

func dataOf(t testing.TB, permit []byte) []byte {
	t.Helper()
	var parsed ParsedSessionPermit
	if err := cbor.Unmarshal(permit, &parsed); err != nil {
		t.Fatalf("unmarshal permit: %v", err)
	}
	return parsed.Data
}

func expiresAtOf(t testing.TB, permit []byte) int64 {
	t.Helper()
	var data ParsedSessionPermitData
	if err := cbor.Unmarshal(dataOf(t, permit), &data); err != nil {
		t.Fatalf("unmarshal permit data: %v", err)
	}
	return data.ExpiresAt
}

func hashOf(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func mustDecodeHex(t testing.TB, s string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return decoded
}

func flipped(sig []byte) []byte {
	changed := bytes.Clone(sig)
	changed[len(changed)-1] ^= 1
	return changed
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
