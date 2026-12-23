package privatedata

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	cbor "github.com/fxamacker/cbor/v2"
	cose "github.com/veraison/go-cose"
)

const account = "alice"

func TestStepsIsEmptyForNewAccount(t *testing.T) {
	chain, _ := chainWith()

	steps, err := chain.Steps(t.Context(), account)
	if err != nil {
		t.Fatalf("Steps: %v", err)
	}
	if len(steps) != 0 {
		t.Fatalf("got %d steps, want 0", len(steps))
	}
}

func TestStepsReturnsStorageError(t *testing.T) {
	storageErr := errors.New("disk on fire")
	chain := NewTrustedPasskeyChain(
		&brokenStorage{stepsErr: storageErr},
		slog.New(slog.DiscardHandler),
	)

	_, err := chain.Steps(t.Context(), account)
	if !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v", err, storageErr)
	}
}

func TestAppendAcceptsFirstStep(t *testing.T) {
	chain, storage := chainWith()
	first := firstStep(t)

	if err := chain.Append(t.Context(), account, first, recordsOf(first)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	assertStored(t, storage, account, first)
}

func TestAppendAcceptsLinkedSteps(t *testing.T) {
	chain, storage := chainWith()
	steps := linkedSteps(t, 5)

	mustAppend(t, chain, account, steps...)
	assertStored(t, storage, account, steps...)
}

func TestAppendAcceptsPrevWithEitherAlgorithm(t *testing.T) {
	for _, alg := range []int64{HashSHA384, HashSHA512} {
		t.Run(fmt.Sprint(alg), func(t *testing.T) {
			first := firstStep(t)
			chain, storage := chainWith(first)
			prev := mustHashOf(t, alg, hashInput(t, first))
			second := signedStep(t, bodyBytes(t, prev, owner()), owner().signer())

			if err := chain.Append(t.Context(), account, second, recordsOf(second)); err != nil {
				t.Fatalf("Append: %v", err)
			}
			assertStored(t, storage, account, first, second)
		})
	}
}

// Writers may switch algorithms, so links of both kinds can follow each other.
func TestAppendAcceptsAChainWhoseLinksSwitchAlgorithms(t *testing.T) {
	chain, storage := chainWith()
	steps := [][]byte{firstStep(t)}
	for i, alg := range []int64{HashSHA512, HashSHA384, HashSHA512, HashSHA384} {
		prev := mustHashOf(t, alg, hashInput(t, steps[i]))
		steps = append(steps, signedStep(t, bodyBytes(t, prev, owner()), owner().signer()))
	}

	mustAppend(t, chain, account, steps...)
	assertStored(t, storage, account, steps...)
	assertLinked(t, steps)
}

func TestAppendAcceptsStepAtSizeLimit(t *testing.T) {
	chain, storage := chainWith()
	step := stepOfSize(t, ChainStepSizeLimit)

	if err := chain.Append(t.Context(), account, step, recordsOf(step)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	assertStored(t, storage, account, step)
}

// The client ignores passkey fields it doesn't know, so later versions can add
// some. The record is stored as it came.
func TestAppendAcceptsUnknownPasskeyFields(t *testing.T) {
	chain, storage := chainWith()
	p := newTestPasskey("p").with(func(e map[string]any) {
		e["added_later"] = "something"
	})
	step := signedStep(t, bodyBytes(t, nil, p), p.signer())

	if err := chain.Append(t.Context(), account, step, recordsOf(step)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	assertStored(t, storage, account, step)
	assertStoredRecords(t, storage, account, p.entry)
}

func TestAppendRejectsInvalidSteps(t *testing.T) {
	first := firstStep(t)
	second := nextStep(t, first)
	body := bodyBytes(t, nil, owner())
	ownerSig := map[int64]any{
		cose.HeaderLabelAlgorithm: int64(cose.AlgorithmES384),
		cose.HeaderLabelKeyID:     owner().id,
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	cases := []struct {
		name     string
		existing [][]byte
		step     []byte
		want     error
	}{
		{
			name: "one byte over the size limit",
			step: stepOfSize(t, ChainStepSizeLimit+1),
			want: ErrStepTooLarge,
		},
		{
			name: "empty input",
			step: []byte{},
			want: ErrStepUnmarshal,
		},
		{
			name: "not cbor",
			step: []byte("not a step"),
			want: ErrStepUnmarshal,
		},
		{
			name: "cbor null",
			step: []byte{0xf6},
			want: ErrStepUnmarshal,
		},
		{
			name: "cbor array instead of a step",
			step: marshal(t, []int{1, 2, 3}),
			want: ErrStepUnmarshal,
		},
		{
			name: "truncated step",
			step: first[:len(first)-1],
			want: ErrStepUnmarshal,
		},
		{
			name: "trailing bytes after the step",
			step: append(bytes.Clone(first), 0),
			want: ErrStepUnmarshal,
		},
		{
			name: "untagged step",
			step: first[2:],
			want: ErrStepUnmarshal,
		},
		{
			name: "step under the COSE_Sign1 tag",
			step: append([]byte{0xd2}, first[2:]...),
			want: ErrStepUnmarshal,
		},
		{
			name: "no signatures",
			step: rawStep(t, body),
			want: ErrStepUnmarshal,
		},
		{
			name: "empty signature",
			step: rawStep(t, body, rawSignature{ownerSig, []byte{}}),
			want: ErrStepUnmarshal,
		},
		{
			name: "detached body",
			step: rawStep(t, nil, rawSignature{ownerSig, make([]byte, 96)}),
			want: ErrStepUnmarshal,
		},
		{
			name: "signature without an alg",
			step: rawStep(t, body, rawSignature{
				map[int64]any{cose.HeaderLabelKeyID: owner().id},
				make([]byte, 96),
			}),
			want: ErrStepUnmarshal,
		},
		{
			name: "signature with an alg that isn't allowed",
			step: signedStep(t, body, stepSigner{
				kid: owner().id,
				key: p256,
				alg: cose.AlgorithmES256,
			}),
			want: ErrStepUnmarshal,
		},
		{
			name: "no typ",
			step: stepWithTyp(t, nil),
			want: ErrStepUnmarshal,
		},
		{
			name: "permit typ",
			step: stepWithTyp(t, TypPermitV1),
			want: ErrStepUnmarshal,
		},
		{
			name: "typ is a number",
			step: stepWithTyp(t, uint64(1)),
			want: ErrStepUnmarshal,
		},
		{
			name: "typ with a version that isn't a number",
			step: stepWithTyp(t, "application/wallet-step+cose; v=x"),
			want: ErrStepUnmarshal,
		},
		{
			name: "typ with another parameter",
			step: stepWithTyp(t, "application/wallet-step+cose; v=1; x=2"),
			want: ErrStepUnmarshal,
		},
		// Only the exact typ is accepted, even for the same version.
		{
			name: "same version, written differently",
			step: stepWithTyp(t, "application/wallet-step+cose;v=1"),
			want: ErrStepUnmarshal,
		},
		{
			name: "version 0",
			step: stepWithTyp(t, "application/wallet-step+cose; v=0"),
			want: ErrStepUnsupportedVersion,
		},
		{
			name: "version 2",
			step: stepWithTyp(t, "application/wallet-step+cose; v=2"),
			want: ErrStepUnsupportedVersion,
		},
		// go-cose refuses leading or trailing whitespace in a typ, so only the
		// spacing inside is tested.
		{
			name: "version 2, with other spacing",
			step: stepWithTyp(t, "application/wallet-step+cose ;  v=2"),
			want: ErrStepUnsupportedVersion,
		},
		{
			name:     "later step from version 2",
			existing: [][]byte{first},
			step:     stepWithTyp(t, "application/wallet-step+cose; v=2"),
			want:     ErrStepUnsupportedVersion,
		},
		{
			name: "body is not cbor",
			step: signedStep(t, []byte{0xff}, owner().signer()),
			want: ErrStepBodyUnmarshal,
		},
		{
			name: "body is not a map",
			step: signedStep(t, marshal(t, []int{1}), owner().signer()),
			want: ErrStepBodyUnmarshal,
		},
		// The typ carries the version now, so the old field is refused like any
		// other unknown one.
		{
			name: "body with a version field",
			step: signedStep(t, bodyWith(t, nil, func(b map[string]any) {
				b["version"] = 1
			}), owner().signer()),
			want: ErrStepBodyUnmarshal,
		},
		{
			name: "body with the same field twice",
			step: signedStep(t, rawMap(t,
				"prev", nil,
				"prev", nil,
				"passkey_records", []any{owner().recordHash()},
			), owner().signer()),
			want: ErrStepBodyUnmarshal,
		},
		{
			name: "passkey_records is not a list",
			step: signedStep(t, bodyWith(t, nil, func(b map[string]any) {
				b["passkey_records"] = "nope"
			}), owner().signer()),
			want: ErrStepBodyUnmarshal,
		},
		{
			name: "passkey record listed by something that isn't a hash",
			step: signedStep(t, bodyWith(t, nil, func(b map[string]any) {
				b["passkey_records"] = []any{42}
			}), owner().signer()),
			want: ErrStepBodyUnmarshal,
		},
		// The old body, with the passkeys themselves, is refused like any
		// other unknown field.
		{
			name: "passkeys listed in the body",
			step: signedStep(t, bodyWith(t, nil, func(b map[string]any) {
				b["passkeys"] = []any{owner().entry}
			}), owner().signer()),
			want: ErrStepBodyUnmarshal,
		},
		{
			name: "no passkey_records field",
			step: signedStep(t, bodyWith(t, nil, func(b map[string]any) {
				delete(b, "passkey_records")
			}), owner().signer()),
			want: ErrStepNoPasskeys,
		},
		{
			name: "empty passkey list",
			step: signedStep(t, bodyBytes(t, nil), owner().signer()),
			want: ErrStepNoPasskeys,
		},
		{
			name: "same passkey listed twice",
			step: signedStep(t, bodyBytes(t, nil, owner(), owner()), owner().signer()),
			want: ErrStepDuplicatePasskey,
		},
		{
			name:     "prev of the wrong type",
			existing: [][]byte{first},
			step:     signedStep(t, bodyBytes(t, "not a hash", owner()), owner().signer()),
			want:     ErrStepBodyUnmarshal,
		},
		{
			name:     "prev as a bare digest",
			existing: [][]byte{first},
			step:     signedStep(t, bodyBytes(t, stepHash(t, first).Digest, owner()), owner().signer()),
			want:     ErrStepBodyUnmarshal,
		},
		{
			name:     "prev as a list of numbers",
			existing: [][]byte{first},
			step: signedStep(t, bodyBytes(t,
				[]any{HashSHA512, numbers(stepHash(t, first).Digest)},
				owner(),
			), owner().signer()),
			want: ErrStepBodyUnmarshal,
		},
		{
			name:     "prev with an unsupported algorithm",
			existing: [][]byte{first},
			step: signedStep(t, bodyBytes(t,
				cbor.RawMessage(cborHash(t, -16, make([]byte, 32))),
				owner(),
			), owner().signer()),
			want: ErrHashUnsupportedAlgorithm,
		},
		{
			name:     "prev with the wrong length for its algorithm",
			existing: [][]byte{first},
			step: signedStep(t, bodyBytes(t,
				cbor.RawMessage(cborHash(t, HashSHA384, stepHash(t, first).Digest)),
				owner(),
			), owner().signer()),
			want: ErrStepBodyUnmarshal,
		},
		{
			name: "first step with prev",
			step: signedStep(t, bodyBytes(t, stepHash(t, first), owner()), owner().signer()),
			want: ErrStepIsFirstWithPrev,
		},
		{
			name:     "later step without prev",
			existing: [][]byte{first},
			// Another passkey, so it isn't a retry of the stored first step.
			step: chainOf(t, newTestPasskey("bob")),
			want: ErrStepMissingPrev,
		},
		{
			name:     "prev that matches nothing",
			existing: [][]byte{first},
			step:     signedStep(t, bodyBytes(t, NewHash([]byte("elsewhere")), owner()), owner().signer()),
			want:     ErrPrevMismatch,
		},
		// The hash covers [protected, body], not the body alone.
		{
			name:     "prev that hashes only the previous body",
			existing: [][]byte{first},
			step:     signedStep(t, bodyBytes(t, NewHash(payloadOf(t, first)), owner()), owner().signer()),
			want:     ErrPrevMismatch,
		},
		// Nor the signatures, which can change without the keys.
		{
			name:     "prev that hashes the whole previous step",
			existing: [][]byte{first},
			step:     signedStep(t, bodyBytes(t, NewHash(first), owner()), owner().signer()),
			want:     ErrPrevMismatch,
		},
		{
			name:     "prev that points at an older step",
			existing: [][]byte{first, second},
			// Another passkey list than second's, so it isn't a retry of it.
			step: signedStep(t,
				linked(t, first, owner(), newTestPasskey("bob")),
				owner().signer(),
			),
			want: ErrPrevMismatch,
		},
		{
			name:     "SHA-384 prev that points at an older step",
			existing: [][]byte{first, second},
			step: signedStep(t, bodyBytes(t,
				mustHashOf(t, HashSHA384, hashInput(t, first)),
				owner(),
			), owner().signer()),
			want: ErrPrevMismatch,
		},
		{
			name:     "retry of the last step",
			existing: [][]byte{first, second},
			step:     second,
			want:     ErrStepAlreadyAppended,
		},
		{
			name:     "retry of an earlier step",
			existing: [][]byte{first, second},
			step:     first,
			want:     ErrStepAlreadyAppended,
		},
		{
			name:     "retry of the last step with its signature re-encoded as (r, n-s)",
			existing: [][]byte{first, second},
			step:     withSignature(t, second, 0, highS(t, signatureOf(t, second, 0))),
			want:     ErrStepAlreadyAppended,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain, storage := chainWith(tc.existing...)

			err := chain.Append(t.Context(), account, tc.step, recordsOf(tc.step))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			assertStored(t, storage, account, tc.existing...)
		})
	}
}

// Keys come from the backend's clients, so each one gets the client's strict
// COSE_Key checks, and a step with one bad key is refused whole.
func TestAppendRejectsAPasskeyWithABadKey(t *testing.T) {
	p := owner()
	signing := signingKeyMap(&p.key.PublicKey)
	recipient := recipientKeyMap(p.recipient)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	p256Point, err := p256.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("p-256 point: %v", err)
	}
	signingPoint, err := p.key.PublicKey.ECDH()
	if err != nil {
		t.Fatalf("p-384 point: %v", err)
	}

	cases := []struct {
		name  string
		field string
		key   any // nil leaves the key out
	}{
		{"signing key missing", "chain_signing_key", nil},
		{"signing key is a bare point", "chain_signing_key", signingPoint.Bytes()},
		{"signing key is garbage", "chain_signing_key", []byte("garbage")},
		{"signing key without an alg", "chain_signing_key", withParam(signing, keyLabelAlg, nil)},
		{"signing key with an alg that isn't allowed", "chain_signing_key", withParam(signing, keyLabelAlg, int64(cose.AlgorithmES256))},
		{"signing key with a recipient alg", "chain_signing_key", withParam(signing, keyLabelAlg, int64(algHPKE1KE))},
		{"signing key on a curve that isn't allowed", "chain_signing_key", ec2KeyMap(cose.AlgorithmES384, coseCurveP256, p256Point.Bytes())},
		{"signing key on an unknown curve", "chain_signing_key", withParam(signing, keyLabelCrv, int64(8))},
		{"signing key off its curve", "chain_signing_key", withParam(signing, keyLabelX, bytes.Repeat([]byte{1}, 48))},
		{"signing key with a short coordinate", "chain_signing_key", withParam(signing, keyLabelX, signing[keyLabelX].([]byte)[:47])},
		{"signing key compressed", "chain_signing_key", withParam(signing, keyLabelY, true)},
		{"signing key carries its private part", "chain_signing_key", withParam(signing, keyLabelD, make([]byte, 48))},
		{"signing key that isn't EC2", "chain_signing_key", withParam(signing, keyLabelKty, int64(1))},
		{"recipient key missing", "recipient_key", nil},
		{"recipient key is garbage", "recipient_key", []byte("garbage")},
		{"recipient key without an alg", "recipient_key", withParam(recipient, keyLabelAlg, nil)},
		{"recipient key with a signing alg", "recipient_key", withParam(recipient, keyLabelAlg, int64(cose.AlgorithmES384))},
		{"recipient key off its curve", "recipient_key", withParam(recipient, keyLabelX, bytes.Repeat([]byte{1}, 48))},
		{"recipient key compressed", "recipient_key", withParam(recipient, keyLabelY, true)},
		{"recipient key carries its private part", "recipient_key", withParam(recipient, keyLabelD, make([]byte, 48))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain, storage := chainWith()
			listed := p.with(func(e map[string]any) {
				if tc.key == nil {
					delete(e, tc.field)
				} else {
					e[tc.field] = tc.key
				}
			})
			step := signedStep(t, bodyBytes(t, nil, listed), p.signer())

			err := chain.Append(t.Context(), account, step, recordsOf(step))
			if !errors.Is(err, ErrPasskeyRecordUnreadable) {
				t.Fatalf("got %v, want %v", err, ErrPasskeyRecordUnreadable)
			}
			assertStored(t, storage, account)
		})
	}
}

// The client refuses a record missing any of its fields, or with one written
// twice, so a step every client would reject isn't stored.
func TestAppendRejectsAnIncompletePasskeyEntry(t *testing.T) {
	p := owner()
	fields := p.entryFields()
	var cases []struct {
		name  string
		entry cbor.RawMessage
	}
	add := func(name string, entry []byte) {
		cases = append(cases, struct {
			name  string
			entry cbor.RawMessage
		}{name, entry})
	}

	for _, field := range []string{
		"credential_id",
		"prf_input",
		"hkdf_input",
		"chain_signing_private_key_encrypted",
		"recipient_private_key_encrypted",
	} {
		add(field+" missing", p.with(func(e map[string]any) {
			delete(e, field)
		}).entry)
		add(field+" is null", p.with(func(e map[string]any) {
			e[field] = nil
		}).entry)
		add(field+" is text", p.with(func(e map[string]any) {
			e[field] = "text"
		}).entry)
	}
	add("a field written twice", rawMap(t,
		"credential_id", fields["credential_id"],
		"credential_id", fields["credential_id"],
		"prf_input", fields["prf_input"],
		"hkdf_input", fields["hkdf_input"],
		"chain_signing_key", fields["chain_signing_key"],
		"chain_signing_private_key_encrypted", fields["chain_signing_private_key_encrypted"],
		"recipient_key", fields["recipient_key"],
		"recipient_private_key_encrypted", fields["recipient_private_key_encrypted"],
	))

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain, storage := chainWith()
			listed := *p
			listed.entry = register(tc.entry)
			step := signedStep(t, bodyBytes(t, nil, &listed), p.signer())

			err := chain.Append(t.Context(), account, step, recordsOf(step))
			if !errors.Is(err, ErrPasskeyRecordUnreadable) {
				t.Fatalf("got %v, want %v", err, ErrPasskeyRecordUnreadable)
			}
			assertStored(t, storage, account)
		})
	}
}

// Empty is not missing: the client accepts empty byte strings.
func TestAppendAcceptsEmptyPasskeyByteFields(t *testing.T) {
	chain, storage := chainWith()
	p := newTestPasskey("p").with(func(e map[string]any) {
		e["prf_input"] = []byte{}
		e["hkdf_input"] = []byte{}
	})
	step := signedStep(t, bodyBytes(t, nil, p), p.signer())

	if err := chain.Append(t.Context(), account, step, recordsOf(step)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	assertStored(t, storage, account, step)
}

// A passkey that stays trusted keeps its record, so the account stores one
// record per passkey, however many steps list it.
func TestAppendStoresEachRecordOnce(t *testing.T) {
	chain, storage := chainWith()
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	first := chainOf(t, alice)
	addBob := signedStep(t, linked(t, first, alice, bob), alice.signer(), bob.signer())
	dropBob := signedStep(t, linked(t, addBob, alice), alice.signer())

	mustAppend(t, chain, account, first, addBob, dropBob)

	assertStored(t, storage, account, first, addBob, dropBob)
	assertStoredRecords(t, storage, account, alice.entry, bob.entry)
}

func TestAppendRejectsAStepWhoseRecordIsMissing(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	first := chainOf(t, alice)
	addBob := signedStep(t, linked(t, first, alice, bob), alice.signer(), bob.signer())
	chain, storage := chainWith(first)

	err := chain.Append(t.Context(), account, addBob, nil)

	if !errors.Is(err, ErrPasskeyRecordMissing) {
		t.Fatalf("got %v, want %v", err, ErrPasskeyRecordMissing)
	}
	assertStored(t, storage, account, first)
	assertStoredRecords(t, storage, account, alice.entry)
}

// The step is signed over the hashes, so a record under the same credential
// ID but with other bytes isn't the one it lists.
func TestAppendRejectsARecordThatDoesntMatchTheListedHash(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	impostor := newTestPasskey("bob")
	first := chainOf(t, alice)
	addBob := signedStep(t, linked(t, first, alice, bob), alice.signer(), bob.signer())
	chain, storage := chainWith(first)

	err := chain.Append(t.Context(), account, addBob, [][]byte{impostor.entry})

	if !errors.Is(err, ErrPasskeyRecordNotListed) {
		t.Fatalf("got %v, want %v", err, ErrPasskeyRecordNotListed)
	}
	assertStored(t, storage, account, first)
	assertStoredRecords(t, storage, account, alice.entry)
}

// Only records a step lists are stored, so nothing stray piles up.
func TestAppendRejectsARecordTheStepDoesntList(t *testing.T) {
	chain, storage := chainWith()
	first := firstStep(t)
	stray := newTestPasskey("stray")

	err := chain.Append(t.Context(), account, first, append(recordsOf(first), stray.entry))

	if !errors.Is(err, ErrPasskeyRecordNotListed) {
		t.Fatalf("got %v, want %v", err, ErrPasskeyRecordNotListed)
	}
	assertStored(t, storage, account)
	assertStoredRecords(t, storage, account)
}

func TestAppendRejectsARecordOverTheSizeLimit(t *testing.T) {
	chain, storage := chainWith()
	first := firstStep(t)

	err := chain.Append(t.Context(), account, first, [][]byte{make([]byte, PasskeyRecordSizeLimit+1)})

	if !errors.Is(err, ErrPasskeyRecordTooLarge) {
		t.Fatalf("got %v, want %v", err, ErrPasskeyRecordTooLarge)
	}
	assertStored(t, storage, account)
}

// A retried upload may send records the account already has; they aren't
// stored twice.
func TestAppendDoesntStoreARecordTwice(t *testing.T) {
	first := firstStep(t)
	chain, storage := chainWith(first)
	second := nextStep(t, first)

	if err := chain.Append(t.Context(), account, second, recordsOf(second)); err != nil {
		t.Fatalf("Append: %v", err)
	}

	assertStored(t, storage, account, first, second)
	assertStoredRecords(t, storage, account, owner().entry)
}

// A record that parses like a passkey's current one, but with other bytes, is
// a changed passkey: another trusted passkey can't swap it, even in fields
// this version doesn't read.
func TestAppendRejectsARecordThatParsesAlikeButHasOtherBytes(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	first := chainOf(t, alice)
	addBob := signedStep(t, linked(t, first, alice, bob), alice.signer(), bob.signer())
	chain, storage := chainWith(first, addBob)
	aliceExtra := alice.with(func(e map[string]any) {
		e["added_later"] = "x"
	})
	step := signedStep(t, linked(t, addBob, aliceExtra, bob), bob.signer())

	err := chain.Append(t.Context(), account, step, [][]byte{aliceExtra.entry})

	if !errors.Is(err, ErrStepPasskeyChanged) {
		t.Fatalf("got %v, want %v", err, ErrStepPasskeyChanged)
	}
	assertStored(t, storage, account, first, addBob)
	assertStoredRecords(t, storage, account, alice.entry, bob.entry)
}

// What counts is the record's bytes, not which hash names it: the same record
// named by SHA-384 instead of SHA-512 is the same passkey, unchanged.
func TestAppendAcceptsAnUnchangedRecordNamedByAnotherAlgorithm(t *testing.T) {
	alice := newTestPasskey("alice")
	first := chainOf(t, alice)
	chain, storage := chainWith(first)
	body := marshal(t, map[string]any{
		"prev":            stepHash(t, first),
		"passkey_records": []any{mustHashOf(t, HashSHA384, alice.entry)},
	})
	step := signedStep(t, body, alice.signer())

	if err := chain.Append(t.Context(), account, step, nil); err != nil {
		t.Fatalf("Append: %v", err)
	}
	assertStored(t, storage, account, first, step)
	assertStoredRecords(t, storage, account, alice.entry)
}

func TestPasskeyRecordsReturnsTheStoredRecords(t *testing.T) {
	alice := newTestPasskey("alice")
	chain, _ := chainWith(chainOf(t, alice))

	records, err := chain.PasskeyRecords(t.Context(), account)
	if err != nil {
		t.Fatalf("PasskeyRecords: %v", err)
	}
	if len(records) != 1 || !bytes.Equal(records[0], alice.entry) {
		t.Fatalf("got %d records, want alice's", len(records))
	}
}

func TestAppendChecksStepSignatures(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	carol := newTestPasskey("carol")
	stranger := newTestPasskey("stranger")

	aliceOnly := chainOf(t, alice)
	aliceAndBob := signedStep(t, bodyBytes(t, nil, alice, bob), alice.signer(), bob.signer())

	toAlice := linked(t, aliceOnly, alice)
	addBob := linked(t, aliceOnly, alice, bob)
	addBobFirst := linked(t, aliceOnly, bob, alice)
	fromBoth := linked(t, aliceAndBob, alice, bob)
	dropBob := linked(t, aliceAndBob, alice)

	// The same passkey, signed under the same prev, but by SHA-384, so it's a
	// different body to copy alice's signature onto.
	otherBody := bodyBytes(t, mustHashOf(t, HashSHA384, hashInput(t, aliceOnly)), alice)
	copiedSig := editStep(t, signedStep(t, otherBody, alice.signer()), func(m *cose.SignMessage) {
		m.Signatures[0].Signature = signatureOf(t, signedStep(t, toAlice, alice.signer()), 0)
	})
	der, err := ecdsa.SignASN1(rand.Reader, alice.key, make([]byte, 48))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	cases := []struct {
		name string
		prev []byte
		step []byte
		want error
	}{
		{
			name: "first step signed by its passkey",
			step: aliceOnly,
		},
		{
			name: "first step signed by both its passkeys",
			step: aliceAndBob,
		},
		{
			name: "first step listing two passkeys, signed by one",
			step: signedStep(t, bodyBytes(t, nil, alice, bob), alice.signer()),
			want: ErrStepNewPasskeyNotSigned,
		},
		{
			name: "first step signed by a passkey it doesn't list",
			step: signedStep(t, bodyBytes(t, nil, alice), stranger.signer()),
			want: ErrStepUnknownSigner,
		},
		{
			name: "first step with an extra unknown signer",
			step: signedStep(t, bodyBytes(t, nil, alice), alice.signer(), stranger.signer()),
			want: ErrStepUnknownSigner,
		},
		{
			name: "first step signed with another key under its passkey's ID",
			step: signedStep(t, bodyBytes(t, nil, alice), stranger.signerAs(alice.id)),
			want: ErrStepBadSignature,
		},
		{
			name: "first step signature without a kid",
			step: signedStep(t, bodyBytes(t, nil, alice), alice.signerAs(nil)),
			want: ErrStepUnknownSigner,
		},
		{
			name: "signed by a passkey from the previous step",
			prev: aliceOnly,
			step: signedStep(t, toAlice, alice.signer()),
		},
		{
			name: "signed by one of several trusted passkeys",
			prev: aliceAndBob,
			step: signedStep(t, fromBoth, bob.signer()),
		},
		{
			name: "removing a passkey, signed by the one that stays",
			prev: aliceAndBob,
			step: signedStep(t, dropBob, alice.signer()),
		},
		{
			name: "removing a passkey, signed by the one removed",
			prev: aliceAndBob,
			step: signedStep(t, dropBob, bob.signer()),
		},
		{
			name: "adding a passkey, signed by the old and the new one",
			prev: aliceOnly,
			step: signedStep(t, addBob, alice.signer(), bob.signer()),
		},
		{
			name: "adding a passkey listed first, signed by the old and the new one",
			prev: aliceOnly,
			step: signedStep(t, addBobFirst, alice.signer(), bob.signer()),
		},
		{
			name: "adding a passkey that doesn't sign",
			prev: aliceOnly,
			step: signedStep(t, addBob, alice.signer()),
			want: ErrStepNewPasskeyNotSigned,
		},
		// Every passkey must be compared, not only the first one in the list.
		{
			name: "adding a passkey listed first that doesn't sign",
			prev: aliceOnly,
			step: signedStep(t, addBobFirst, alice.signer()),
			want: ErrStepNewPasskeyNotSigned,
		},
		// A passkey can't add itself without one already in the chain.
		{
			name: "adding a passkey, signed only by the new one",
			prev: aliceOnly,
			step: signedStep(t, addBob, bob.signer()),
			want: ErrStepNotSignedByPrev,
		},
		{
			name: "adding a passkey, its signature made with another key",
			prev: aliceOnly,
			step: signedStep(t, addBob, alice.signer(), stranger.signerAs(bob.id)),
			want: ErrStepBadSignature,
		},
		{
			name: "adding two passkeys at once",
			prev: aliceOnly,
			step: signedStep(t, linked(t, aliceOnly, alice, bob, carol), alice.signer(), bob.signer(), carol.signer()),
			want: ErrStepTooManyNewPasskeys,
		},
		{
			name: "an existing passkey's key changed",
			prev: aliceOnly,
			step: signedStep(t, linked(t, aliceOnly, newTestPasskey("alice")), alice.signer()),
			want: ErrStepPasskeyChanged,
		},
		// Fields the server doesn't read are compared too.
		{
			name: "an existing passkey's PRF input changed",
			prev: aliceOnly,
			step: signedStep(t, linked(t, aliceOnly, alice.with(func(e map[string]any) {
				e["prf_input"] = bytes.Repeat([]byte{9}, 32)
			})), alice.signer()),
			want: ErrStepPasskeyChanged,
		},
		{
			name: "signed only by a stranger",
			prev: aliceOnly,
			step: signedStep(t, toAlice, stranger.signer()),
			want: ErrStepUnknownSigner,
		},
		{
			name: "extra signature from an unknown passkey",
			prev: aliceOnly,
			step: signedStep(t, toAlice, alice.signer(), stranger.signer()),
			want: ErrStepUnknownSigner,
		},
		{
			name: "signature without a kid",
			prev: aliceOnly,
			step: signedStep(t, toAlice, alice.signer(), alice.signerAs(nil)),
			want: ErrStepUnknownSigner,
		},
		{
			name: "stranger signing under a trusted credential ID",
			prev: aliceOnly,
			step: signedStep(t, toAlice, stranger.signerAs(alice.id)),
			want: ErrStepBadSignature,
		},
		{
			name: "trusted signature copied from another step",
			prev: aliceOnly,
			step: copiedSig,
			want: ErrStepBadSignature,
		},
		{
			name: "signature in DER instead of r and s",
			prev: aliceOnly,
			step: withSignature(t, signedStep(t, toAlice, alice.signer()), 0, der),
			want: ErrStepBadSignature,
		},
		{
			name: "signature one byte short",
			prev: aliceOnly,
			step: withSignature(t, signedStep(t, toAlice, alice.signer()), 0,
				signatureOf(t, signedStep(t, toAlice, alice.signer()), 0)[:95]),
			want: ErrStepBadSignature,
		},
		{
			name: "one good and one bad signature from trusted passkeys",
			prev: aliceAndBob,
			step: withSignature(t, signedStep(t, fromBoth, alice.signer(), bob.signer()), 1, make([]byte, 96)),
			want: ErrStepBadSignature,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var existing [][]byte
			if tc.prev != nil {
				existing = [][]byte{tc.prev}
			}
			chain, storage := chainWith(existing...)

			err := chain.Append(t.Context(), account, tc.step, recordsOf(tc.step))
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Append: %v", err)
				}
				assertStored(t, storage, account, append(existing, tc.step)...)
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			assertStored(t, storage, account, existing...)
		})
	}
}

func TestUnsupportedVersionsAreClientErrors(t *testing.T) {
	cases := []struct {
		err  error
		code string
	}{
		{ErrStepUnsupportedVersion, "step_unsupported_version"},
		{ErrPermitUnsupportedVersion, "permit_unsupported_version"},
	}

	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			status, code := MapError(tc.err)
			if status != http.StatusBadRequest || code != tc.code {
				t.Fatalf("got %d %q, want %d %q", status, code, http.StatusBadRequest, tc.code)
			}
		})
	}
}

func TestAppendKeepsAccountsSeparate(t *testing.T) {
	chain, storage := chainWith()
	alice := linkedSteps(t, 2)
	mustAppend(t, chain, "alice", alice...)

	next := nextStep(t, alice[1])
	err := chain.Append(t.Context(), "bob", next, recordsOf(next))
	if !errors.Is(err, ErrStepIsFirstWithPrev) {
		t.Fatalf("got %v, want %v", err, ErrStepIsFirstWithPrev)
	}

	bob := firstStep(t)
	if err := chain.Append(t.Context(), "bob", bob, recordsOf(bob)); err != nil {
		t.Fatalf("Append: %v", err)
	}

	assertStored(t, storage, "alice", alice...)
	assertStored(t, storage, "bob", bob)
}

func TestAppendReportsStorageReadFailure(t *testing.T) {
	storageErr := errors.New("disk on fire")
	storage := &brokenStorage{stepsErr: storageErr}
	chain := NewTrustedPasskeyChain(storage, slog.New(slog.DiscardHandler))
	first := firstStep(t)

	err := chain.Append(t.Context(), account, first, recordsOf(first))
	if !errors.Is(err, ErrCouldntGetSteps) || !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v wrapping %v", err, ErrCouldntGetSteps, storageErr)
	}
	if storage.appendCalls != 0 {
		t.Fatalf("storage.Append called %d times, want 0", storage.appendCalls)
	}
	if status := statusOf(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
}

func TestAppendReportsStorageWriteFailure(t *testing.T) {
	storageErr := errors.New("disk full")
	chain := NewTrustedPasskeyChain(
		&brokenStorage{appendErr: storageErr},
		slog.New(slog.DiscardHandler),
	)
	first := firstStep(t)

	err := chain.Append(t.Context(), account, first, recordsOf(first))
	if !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v", err, storageErr)
	}
	if status := statusOf(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
}

func TestAppendReportsPasskeyRecordReadFailure(t *testing.T) {
	storageErr := errors.New("disk on fire")
	storage := &brokenStorage{recordsErr: storageErr}
	chain := NewTrustedPasskeyChain(storage, slog.New(slog.DiscardHandler))
	first := firstStep(t)

	err := chain.Append(t.Context(), account, first, recordsOf(first))
	if !errors.Is(err, ErrCouldntGetPasskeyRecords) || !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v wrapping %v", err, ErrCouldntGetPasskeyRecords, storageErr)
	}
	if storage.appendCalls != 0 {
		t.Fatalf("storage.Append called %d times, want 0", storage.appendCalls)
	}
	if status := statusOf(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
}

func TestAppendReportsCorruptStoredStep(t *testing.T) {
	brokenKey := owner().with(func(e map[string]any) {
		e["chain_signing_key"] = []byte("garbage")
	})
	unreadableBody := signedStep(t, []byte{0xff}, owner().signer())
	listsABrokenKey := signedStep(t, bodyBytes(t, nil, brokenKey), owner().signer())

	cases := []struct {
		name   string
		stored []byte
		prev   Hash
	}{
		{"not a step", []byte("not a step"), NewHash([]byte("elsewhere"))},
		{"body isn't readable", unreadableBody, stepHash(t, unreadableBody)},
		{"lists a broken key", listsABrokenKey, stepHash(t, listsABrokenKey)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain, storage := chainWith(tc.stored)
			step := signedStep(t, bodyBytes(t, tc.prev, owner()), owner().signer())

			err := chain.Append(t.Context(), account, step, recordsOf(step))
			if !errors.Is(err, ErrStoredStepCorrupt) {
				t.Fatalf("got %v, want %v", err, ErrStoredStepCorrupt)
			}
			if status := statusOf(err); status != http.StatusInternalServerError {
				t.Fatalf("got status %d, want 500", status)
			}
			assertStored(t, storage, account, tc.stored)
		})
	}
}

func TestAppendLetsOnlyOneConcurrentWriterWin(t *testing.T) {
	const writers = 50
	first := firstStep(t)
	chain, storage := chainWith(first)

	// Signatures are randomized, so the candidates differ even with one body.
	candidates := make([][]byte, writers)
	for i := range writers {
		candidates[i] = nextStep(t, first)
	}

	errs := make([]error, writers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = chain.Append(t.Context(), account, candidates[i], recordsOf(candidates[i]))
		}()
	}
	close(start)
	wg.Wait()

	winner := -1
	for i, err := range errs {
		if err == nil {
			if winner != -1 {
				t.Fatalf("writers %d and %d both won", winner, i)
			}
			winner = i
			continue
		}
		if status := statusOf(err); status != http.StatusConflict {
			t.Errorf("writer %d: got status %d (%v), want 409", i, status, err)
		}
	}
	if winner == -1 {
		t.Fatal("no writer won")
	}
	assertStored(t, storage, account, first, candidates[winner])
}

func TestAppendNeverForksUnderContention(t *testing.T) {
	const writers, length = 8, 40
	chain, storage := chainWith(firstStep(t))

	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				steps, err := chain.Steps(t.Context(), account)
				if err != nil {
					t.Errorf("writer %d: Steps: %v", w, err)
					return
				}
				if len(steps) >= length {
					return
				}
				step, err := buildNext(steps[len(steps)-1])
				if err != nil {
					t.Errorf("writer %d: build step: %v", w, err)
					return
				}
				err = chain.Append(t.Context(), account, step, recordsOf(step))
				if err != nil && statusOf(err) != http.StatusConflict {
					t.Errorf("writer %d: Append: %v", w, err)
					return
				}
			}
		}()
	}
	wg.Wait()

	steps := storedSteps(storage, account)
	if len(steps) != length {
		t.Fatalf("stored %d steps, want %d", len(steps), length)
	}
	assertLinked(t, steps)
}

func TestAppendHandlesManyAccountsConcurrently(t *testing.T) {
	const accounts, length = 20, 10
	chain, storage := chainWith()

	chains := make([][][]byte, accounts)
	for i := range accounts {
		chains[i] = linkedSteps(t, length)
	}

	var wg sync.WaitGroup
	for i := range accounts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, step := range chains[i] {
				err := chain.Append(t.Context(), fmt.Sprintf("account-%d", i), step, recordsOf(step))
				if err != nil {
					t.Errorf("account %d: %v", i, err)
					return
				}
			}
		}()
	}
	wg.Wait()

	for i := range accounts {
		assertStored(t, storage, fmt.Sprintf("account-%d", i), chains[i]...)
	}
}

func TestMapError(t *testing.T) {
	cases := []struct {
		err        error
		wantStatus int
		wantCode   string
	}{
		{ErrStepNotNext, http.StatusConflict, "step_not_next"},
		{ErrPrevMismatch, http.StatusConflict, "prev_mismatch"},
		{ErrStepAlreadyAppended, http.StatusConflict, "step_already_appended"},
		{ErrStepTooLarge, http.StatusRequestEntityTooLarge, "step_too_large"},
		{ErrStepUnmarshal, http.StatusBadRequest, "step_unreadable"},
		{ErrStepBodyUnmarshal, http.StatusBadRequest, "step_body_unreadable"},
		{ErrStepNotEnoughSigs, http.StatusBadRequest, "step_unsigned"},
		{ErrStepIsFirstWithPrev, http.StatusBadRequest, "first_step_has_prev"},
		{ErrStepMissingPrev, http.StatusBadRequest, "step_missing_prev"},
		{ErrStepNotSignedByPrev, http.StatusBadRequest, "step_not_signed_by_prev"},
		{ErrStepBadSignature, http.StatusBadRequest, "step_bad_signature"},
		{ErrStepNoPasskeys, http.StatusBadRequest, "step_no_passkeys"},
		{ErrStepDuplicatePasskey, http.StatusBadRequest, "step_duplicate_passkey"},
		{ErrStepPasskeyChanged, http.StatusBadRequest, "step_passkey_changed"},
		{ErrStepTooManyNewPasskeys, http.StatusBadRequest, "step_too_many_new_passkeys"},
		{ErrStepUnknownSigner, http.StatusBadRequest, "step_unknown_signer"},
		{ErrStepNewPasskeyNotSigned, http.StatusBadRequest, "step_new_passkey_not_signed"},
		{ErrPasskeyRecordTooLarge, http.StatusRequestEntityTooLarge, "passkey_record_too_large"},
		{ErrPasskeyRecordUnreadable, http.StatusBadRequest, "passkey_record_unreadable"},
		{ErrPasskeyRecordMissing, http.StatusBadRequest, "passkey_record_missing"},
		{ErrPasskeyRecordNotListed, http.StatusBadRequest, "passkey_record_not_listed"},
		{ErrUnauthorized, http.StatusUnauthorized, "unauthorized"},
		{ErrMethodNotAllowed, http.StatusMethodNotAllowed, "method_not_allowed"},
		{ErrStoredStepCorrupt, http.StatusInternalServerError, "internal_error"},
		{ErrCouldntGetSteps, http.StatusInternalServerError, "internal_error"},
		{ErrCouldntGetPasskeyRecords, http.StatusInternalServerError, "internal_error"},
		{errors.New("something unexpected"), http.StatusInternalServerError, "internal_error"},
		{fmt.Errorf("wrapped: %w", ErrPrevMismatch), http.StatusConflict, "prev_mismatch"},
		{fmt.Errorf("wrapped: %w", ErrStepUnmarshal), http.StatusBadRequest, "step_unreadable"},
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

func TestWriteErrorAnswersInJSONByDefault(t *testing.T) {
	recorder := httptest.NewRecorder()
	_, _ = WriteError(recorder, request(""), ErrStepAlreadyAppended)

	if recorder.Code != http.StatusConflict {
		t.Fatalf("got status %d, want 409", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("got Content-Type %q, want application/json", got)
	}
	var body map[string]string
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if len(body) != 1 || body["error"] != "step_already_appended" {
		t.Fatalf("got body %v, want only error: step_already_appended", body)
	}
}

func TestWriteErrorAnswersInCBORWhenAsked(t *testing.T) {
	recorder := httptest.NewRecorder()
	_, _ = WriteError(recorder, request("application/cbor"), ErrStepAlreadyAppended)

	if recorder.Code != http.StatusConflict {
		t.Fatalf("got status %d, want 409", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/cbor" {
		t.Fatalf("got Content-Type %q, want application/cbor", got)
	}
	var body map[string]string
	if err := cbor.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not CBOR: %v", err)
	}
	if len(body) != 1 || body["error"] != "step_already_appended" {
		t.Fatalf("got body %v, want only error: step_already_appended", body)
	}
}

func TestWriteErrorHidesServerErrorDetails(t *testing.T) {
	for _, accept := range []string{"", "application/cbor"} {
		recorder := httptest.NewRecorder()
		err := fmt.Errorf("%w: disk on fire at /var/db", ErrCouldntGetSteps)
		_, _ = WriteError(recorder, request(accept), err)

		if recorder.Code != http.StatusInternalServerError {
			t.Fatalf("%q: got status %d, want 500", accept, recorder.Code)
		}
		if bytes.Contains(recorder.Body.Bytes(), []byte("disk")) {
			t.Fatalf("%q: response leaks the error: %q", accept, recorder.Body.Bytes())
		}
	}
}

// Client input must never panic, never change the chain when rejected,
// and never be reported as a server error.
func FuzzAppend(f *testing.F) {
	first := firstStep(f)
	f.Add(nextStep(f, first))
	f.Add(first)
	f.Add([]byte{})
	f.Add([]byte{0xf6})
	f.Add([]byte("not a step"))

	f.Fuzz(func(t *testing.T, step []byte) {
		chain, storage := chainWith(first)

		err := chain.Append(t.Context(), account, step, recordsOf(step))
		steps := storedSteps(storage, account)
		if err == nil {
			if len(steps) != 2 || !bytes.Equal(steps[1], step) {
				t.Fatalf("accepted step was not stored")
			}
			return
		}
		if len(steps) != 1 {
			t.Fatalf("rejected step changed the chain: %v", err)
		}
		if status := statusOf(err); status >= 500 {
			t.Fatalf("client input caused status %d: %v", status, err)
		}
	})
}

type memoryStorage struct {
	mu      sync.Mutex
	steps   map[string][][]byte
	records map[string][][]byte
}

func (s *memoryStorage) Steps(_ context.Context, account string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte{}, s.steps[account]...), nil
}

func (s *memoryStorage) PasskeyRecords(_ context.Context, account string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte{}, s.records[account]...), nil
}

func (s *memoryStorage) Append(
	_ context.Context,
	account string,
	n int,
	step []byte,
	records [][]byte,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n != len(s.steps[account]) {
		return ErrStepNotNext
	}
	s.steps[account] = append(s.steps[account], bytes.Clone(step))
	for _, record := range records {
		s.records[account] = append(s.records[account], bytes.Clone(record))
	}
	return nil
}

// put stores steps as they are, with the records they list, without the
// chain's checks.
func (s *memoryStorage) put(account string, steps ...[]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, step := range steps {
		s.steps[account] = append(s.steps[account], step)
		for _, record := range recordsOf(step) {
			if !containsBytes(s.records[account], record) {
				s.records[account] = append(s.records[account], record)
			}
		}
	}
}

type brokenStorage struct {
	stepsErr    error
	recordsErr  error
	appendErr   error
	appendCalls int
}

func (s *brokenStorage) Steps(context.Context, string) ([][]byte, error) {
	return nil, s.stepsErr
}

func (s *brokenStorage) PasskeyRecords(context.Context, string) ([][]byte, error) {
	return nil, s.recordsErr
}

func (s *brokenStorage) Append(context.Context, string, int, []byte, [][]byte) error {
	s.appendCalls++
	return s.appendErr
}

func chainWith(existing ...[]byte) (*TrustedPasskeyChain, *memoryStorage) {
	storage := &memoryStorage{steps: map[string][][]byte{}, records: map[string][][]byte{}}
	storage.put(account, existing...)
	return NewTrustedPasskeyChain(storage, slog.New(slog.DiscardHandler)), storage
}

func mustAppend(
	t testing.TB,
	chain *TrustedPasskeyChain,
	account string,
	steps ...[]byte,
) {
	t.Helper()
	for i, step := range steps {
		if err := chain.Append(t.Context(), account, step, recordsOf(step)); err != nil {
			t.Fatalf("Append step %d: %v", i, err)
		}
	}
}

func storedSteps(storage *memoryStorage, account string) [][]byte {
	steps, _ := storage.Steps(context.Background(), account)
	return steps
}

// assertStoredRecords checks the account's stored records are exactly want,
// each once, in any order.
func assertStoredRecords(
	t testing.TB,
	storage *memoryStorage,
	account string,
	want ...[]byte,
) {
	t.Helper()
	got, _ := storage.PasskeyRecords(context.Background(), account)
	if len(got) != len(want) {
		t.Fatalf("stored %d records, want %d", len(got), len(want))
	}
	for i, record := range want {
		if !containsBytes(got, record) {
			t.Fatalf("record %d wasn't stored", i)
		}
	}
}

func assertStored(
	t testing.TB,
	storage *memoryStorage,
	account string,
	want ...[]byte,
) {
	t.Helper()
	got := storedSteps(storage, account)
	if len(got) != len(want) {
		t.Fatalf("stored %d steps, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("stored step %d differs from the one sent", i)
		}
	}
}

func assertLinked(t testing.TB, steps [][]byte) {
	t.Helper()
	for i, step := range steps {
		var body ParsedStepBody
		if err := cbor.Unmarshal(payloadOf(t, step), &body); err != nil {
			t.Fatalf("step %d body: %v", i, err)
		}
		if i == 0 {
			if body.Prev != nil {
				t.Fatalf("first step has prev")
			}
			continue
		}
		if body.Prev == nil || !body.Prev.Matches(hashInput(t, steps[i-1])) {
			t.Fatalf("step %d does not link to step %d", i, i-1)
		}
	}
}

func linkedSteps(t testing.TB, n int) [][]byte {
	t.Helper()
	steps := [][]byte{firstStep(t)}
	for i := 1; i < n; i++ {
		steps = append(steps, nextStep(t, steps[i-1]))
	}
	return steps
}

// firstStep lists and is signed by owner. Signatures are randomized, so two
// calls give different steps.
func firstStep(t testing.TB) []byte {
	t.Helper()
	return chainOf(t, owner())
}

// chainOf is a first step trusting only p.
func chainOf(t testing.TB, p *testPasskey) []byte {
	t.Helper()
	return signedStep(t, bodyBytes(t, nil, p), p.signer())
}

func nextStep(t testing.TB, prev []byte) []byte {
	t.Helper()
	step, err := buildNext(prev)
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	return step
}

// buildNext links a step listing owner to prev. Safe to call from
// goroutines, unlike the helpers that take a testing.TB.
func buildNext(prev []byte) ([]byte, error) {
	input, err := stepHashInputOf(prev)
	if err != nil {
		return nil, err
	}
	body, err := testEncMode.Marshal(bodyFields(NewHash(input), owner()))
	if err != nil {
		return nil, err
	}
	return buildStep(body, owner().signer())
}

// stepOfSize pads a valid first step to exactly size bytes, in its
// unprotected header, which isn't signed or read.
func stepOfSize(t testing.TB, size int) []byte {
	t.Helper()
	step := firstStep(t)
	for n := max(0, size-len(step)-16); n <= size-len(step); n++ {
		padded := editStep(t, step, func(m *cose.SignMessage) {
			m.Headers.Unprotected = cose.UnprotectedHeader{padLabel: make([]byte, n)}
			m.Headers.RawUnprotected = nil
		})
		if len(padded) == size {
			return padded
		}
	}
	t.Fatalf("could not build a step of %d bytes", size)
	return nil
}

// padLabel is a private-use header label for padding.
const padLabel int64 = -65540

// linked is a body listing passkeys, linked to prev.
func linked(t testing.TB, prev []byte, listed ...*testPasskey) []byte {
	t.Helper()
	return bodyBytes(t, stepHash(t, prev), listed...)
}

func bodyBytes(t testing.TB, prev any, listed ...*testPasskey) []byte {
	t.Helper()
	return marshal(t, bodyFields(prev, listed...))
}

// bodyWith is bodyBytes listing owner, with change applied to the fields
// before encoding.
func bodyWith(t testing.TB, prev any, change func(map[string]any)) []byte {
	t.Helper()
	fields := bodyFields(prev, owner())
	change(fields)
	return marshal(t, fields)
}

// bodyFields are a step body's fields, as the client writes them: each
// passkey listed by the hash of its record.
func bodyFields(prev any, listed ...*testPasskey) map[string]any {
	hashes := make([]any, len(listed))
	for i, p := range listed {
		hashes[i] = p.recordHash()
	}
	return map[string]any{"prev": prev, "passkey_records": hashes}
}

// knownRecords holds the record of every test passkey, so recordsOf can find
// the records a step lists.
var knownRecords sync.Map

func register(record []byte) []byte {
	knownRecords.Store(string(record), record)
	return record
}

// recordsOf is the records step lists that test passkeys made, as a client
// would upload them with it. Doesn't take a testing.TB, so goroutines can use
// it; anything it can't read gives no records.
func recordsOf(step []byte) [][]byte {
	var msg cose.SignMessage
	if err := cbor.Unmarshal(step, &msg); err != nil {
		return nil
	}
	var body struct {
		PasskeyRecords []Hash `cbor:"passkey_records"`
	}
	if err := cbor.Unmarshal(msg.Payload, &body); err != nil {
		return nil
	}

	var records [][]byte
	for _, hash := range body.PasskeyRecords {
		knownRecords.Range(func(_, value any) bool {
			record := value.([]byte)
			if hash.Matches(record) {
				records = append(records, record)
				return false
			}
			return true
		})
	}
	return records
}

func stepHash(t testing.TB, step []byte) Hash {
	t.Helper()
	return NewHash(hashInput(t, step))
}

func hashInput(t testing.TB, step []byte) []byte {
	t.Helper()
	input, err := stepHashInputOf(step)
	if err != nil {
		t.Fatalf("step hash input: %v", err)
	}
	return input
}

// stepHashInputOf is what a step's hash covers: [protected, body]. Written
// out here rather than with the server's helper, so the tests pin it.
func stepHashInputOf(step []byte) ([]byte, error) {
	var msg cose.SignMessage
	if err := cbor.Unmarshal(step, &msg); err != nil {
		return nil, err
	}
	var protected []byte
	if err := cbor.Unmarshal(msg.Headers.RawProtected, &protected); err != nil {
		return nil, err
	}
	return testEncMode.Marshal([]any{protected, msg.Payload})
}

func payloadOf(t testing.TB, step []byte) []byte {
	t.Helper()
	return parseStep(t, step).Payload
}

func signatureOf(t testing.TB, step []byte, i int) []byte {
	t.Helper()
	return parseStep(t, step).Signatures[i].Signature
}

// withSignature replaces signature i with sig, leaving everything it covers
// as it was.
func withSignature(t testing.TB, step []byte, i int, sig []byte) []byte {
	t.Helper()
	return editStep(t, step, func(m *cose.SignMessage) {
		m.Signatures[i].Signature = sig
	})
}

// highS is sig, an ES384 r || s, re-encoded as r || n-s: still valid for the
// same key and data, but other bytes.
func highS(t testing.TB, sig []byte) []byte {
	t.Helper()
	size := len(sig) / 2
	s := new(big.Int).SetBytes(sig[size:])
	flipped := new(big.Int).Sub(elliptic.P384().Params().N, s)
	return append(bytes.Clone(sig[:size]), flipped.FillBytes(make([]byte, size))...)
}

func parseStep(t testing.TB, step []byte) *cose.SignMessage {
	t.Helper()
	var msg cose.SignMessage
	if err := cbor.Unmarshal(step, &msg); err != nil {
		t.Fatalf("parse step: %v", err)
	}
	return &msg
}

// editStep re-encodes a step after edit. The raw headers are reused unless
// edit clears them, so signatures still cover them.
func editStep(t testing.TB, step []byte, edit func(*cose.SignMessage)) []byte {
	t.Helper()
	msg := parseStep(t, step)
	edit(msg)
	data, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatalf("encode step: %v", err)
	}
	return data
}

// stepSigner is one signature to put on a step.
type stepSigner struct {
	kid []byte // nil leaves out the kid header
	key *ecdsa.PrivateKey
	alg cose.Algorithm
}

func signedStep(t testing.TB, body []byte, signers ...stepSigner) []byte {
	t.Helper()
	step, err := buildStep(body, signers...)
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	return step
}

// stepWithTyp is a valid first step with typ as its typ, or none for nil.
func stepWithTyp(t testing.TB, typ any) []byte {
	t.Helper()
	protected := cose.ProtectedHeader{}
	if typ != nil {
		protected[cose.HeaderLabelType] = typ
	}
	step, err := buildStepWith(protected, bodyBytes(t, nil, owner()), owner().signer())
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	return step
}

// buildStep signs body as a tagged COSE_Sign, the way the client does: typ
// outside, alg and kid in each signature's protected header.
func buildStep(body []byte, signers ...stepSigner) ([]byte, error) {
	protected := cose.ProtectedHeader{cose.HeaderLabelType: TypStepV1}
	return buildStepWith(protected, body, signers...)
}

func buildStepWith(
	protected cose.ProtectedHeader,
	body []byte,
	signers ...stepSigner,
) ([]byte, error) {
	msg := cose.NewSignMessage()
	msg.Headers.Protected = protected
	msg.Payload = body

	coseSigners := make([]cose.Signer, len(signers))
	for i, s := range signers {
		signer, err := cose.NewSigner(s.alg, s.key)
		if err != nil {
			return nil, err
		}
		sig := cose.NewSignature()
		sig.Headers.Protected.SetAlgorithm(s.alg)
		if s.kid != nil {
			sig.Headers.Protected[cose.HeaderLabelKeyID] = s.kid
		}
		msg.Signatures = append(msg.Signatures, sig)
		coseSigners[i] = signer
	}

	if err := msg.Sign(rand.Reader, nil, coseSigners...); err != nil {
		return nil, err
	}
	return msg.MarshalCBOR()
}

// rawSignature is a COSE_Signature as given, so tests can write ones go-cose
// refuses to.
type rawSignature struct {
	protected map[int64]any
	signature []byte
}

// rawStep writes a tagged COSE_Sign with the step typ from parts as given,
// without signing. A nil payload is detached.
func rawStep(t testing.TB, payload any, sigs ...rawSignature) []byte {
	t.Helper()
	signatures := make([]any, len(sigs))
	for i, s := range sigs {
		signatures[i] = []any{marshal(t, s.protected), map[int64]any{}, s.signature}
	}
	return marshal(t, cbor.Tag{Number: 98, Content: []any{
		marshal(t, map[int64]any{typLabel: TypStepV1}),
		map[int64]any{},
		payload,
		signatures,
	}})
}

// rawMap writes a CBOR map of the key, value pairs in order, so tests can
// repeat a key.
func rawMap(t testing.TB, pairs ...any) []byte {
	t.Helper()
	if len(pairs)%2 != 0 || len(pairs)/2 > 23 {
		t.Fatal("rawMap: want up to 23 key, value pairs")
	}
	out := []byte{0xa0 | byte(len(pairs)/2)}
	for _, item := range pairs {
		out = append(out, marshal(t, item)...)
	}
	return out
}

// testEncMode writes deterministic CBOR, so a passkey entry is the same
// bytes every time it's listed.
var testEncMode, _ = cbor.CoreDetEncOptions().EncMode()

func marshal(t testing.TB, v any) []byte {
	t.Helper()
	data, err := testEncMode.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

// encode is marshal for setup code without a testing.TB: it panics.
func encode(v any) []byte {
	data, err := testEncMode.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

func statusOf(err error) int {
	status, _ := MapError(err)
	return status
}

func request(accept string) *http.Request {
	r := httptest.NewRequest(http.MethodPut, "/private-data/chain", nil)
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	return r
}

// testPasskey is a passkey as a step lists it, with the private key to sign
// steps and permits.
type testPasskey struct {
	id        []byte
	key       *ecdsa.PrivateKey
	recipient *ecdh.PublicKey
	// entry is the passkey's record, encoded once, so it's the same bytes
	// every time a step lists it, as the client's are.
	entry cbor.RawMessage
}

// Every step built by the generic helpers lists and is signed by this passkey.
var owner = sync.OnceValue(func() *testPasskey { return newTestPasskey("owner") })

// Panics instead of taking a testing.TB, so goroutines can use it too.
func newTestPasskey(name string) *testPasskey {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	recipient, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	p := &testPasskey{id: []byte(name), key: key, recipient: recipient.PublicKey()}
	p.entry = register(encode(p.entryFields()))
	return p
}

// entryFields are the fields the client writes for a passkey.
func (p *testPasskey) entryFields() map[string]any {
	return map[string]any{
		"credential_id":                       p.id,
		"prf_input":                           bytes.Repeat([]byte{1}, 32),
		"hkdf_input":                          bytes.Repeat([]byte{2}, 32),
		"chain_signing_key":                   signingKeyMap(&p.key.PublicKey),
		"chain_signing_private_key_encrypted": []byte("encrypted"),
		"recipient_key":                       recipientKeyMap(p.recipient),
		"recipient_private_key_encrypted":     []byte("encrypted"),
	}
}

// with is p listed with change applied to its entry. It signs with p's key.
func (p *testPasskey) with(change func(map[string]any)) *testPasskey {
	fields := p.entryFields()
	change(fields)
	changed := *p
	changed.entry = register(encode(fields))
	return &changed
}

// recordHash is the hash a step lists p by.
func (p *testPasskey) recordHash() Hash {
	return NewHash(p.entry)
}

func (p *testPasskey) signer() stepSigner {
	return p.signerAs(p.id)
}

// signerAs signs with p's key under another ID, or none for nil.
func (p *testPasskey) signerAs(id []byte) stepSigner {
	return stepSigner{kid: id, key: p.key, alg: cose.AlgorithmES384}
}

func signingKeyMap(public *ecdsa.PublicKey) map[int64]any {
	point, err := public.ECDH()
	if err != nil {
		panic(err)
	}
	return ec2KeyMap(cose.AlgorithmES384, coseCurveP384, point.Bytes())
}

func recipientKeyMap(public *ecdh.PublicKey) map[int64]any {
	return ec2KeyMap(algHPKE1KE, coseCurveP384, public.Bytes())
}

// ec2KeyMap is a COSE_Key for an uncompressed point, as the client writes one.
func ec2KeyMap(alg cose.Algorithm, curve int64, point []byte) map[int64]any {
	size := (len(point) - 1) / 2
	return map[int64]any{
		keyLabelKty: keyTypeEC2,
		keyLabelAlg: int64(alg),
		keyLabelCrv: curve,
		keyLabelX:   point[1 : 1+size],
		keyLabelY:   point[1+size:],
	}
}

// withParam is a copy of key with label set to value, or left out for nil.
func withParam(key map[int64]any, label int64, value any) map[int64]any {
	changed := maps.Clone(key)
	if value == nil {
		delete(changed, label)
	} else {
		changed[label] = value
	}
	return changed
}
