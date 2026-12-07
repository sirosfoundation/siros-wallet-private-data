package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	cbor "github.com/fxamacker/cbor/v2"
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
	first := firstStep(t, "first")

	if err := chain.Append(t.Context(), account, first); err != nil {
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
			first := firstStep(t, "first")
			chain, storage := chainWith(first)
			second := pack(t, body(t, mustHashOf(t, alg, bodyOf(t, first)), "second"))

			if err := chain.Append(t.Context(), account, second); err != nil {
				t.Fatalf("Append: %v", err)
			}
			assertStored(t, storage, account, first, second)
		})
	}
}

// Writers may switch algorithms, so links of both kinds can follow each other.
func TestAppendAcceptsAChainWhoseLinksSwitchAlgorithms(t *testing.T) {
	chain, storage := chainWith()
	steps := [][]byte{firstStep(t, "step-0")}
	for i, alg := range []int64{HashSHA512, HashSHA384, HashSHA512, HashSHA384} {
		prev := mustHashOf(t, alg, bodyOf(t, steps[i]))
		steps = append(steps, pack(t, body(t, prev, fmt.Sprintf("step-%d", i+1))))
	}

	mustAppend(t, chain, account, steps...)
	assertStored(t, storage, account, steps...)
	assertLinked(t, steps)
}

func TestAppendAcceptsStepAtSizeLimit(t *testing.T) {
	chain, storage := chainWith()
	step := stepOfSize(t, ChainStepSizeLimit)

	if err := chain.Append(t.Context(), account, step); err != nil {
		t.Fatalf("Append: %v", err)
	}
	assertStored(t, storage, account, step)
}

func TestAppendRejectsInvalidSteps(t *testing.T) {
	first := firstStep(t, "first")
	second := nextStep(t, first, "second")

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
			name: "cbor array instead of a step",
			step: marshal(t, []int{1, 2, 3}),
			want: ErrStepUnmarshal,
		},
		{
			name: "signatures of the wrong type",
			step: marshal(t, map[string]any{
				"body":       body(t, nil, "x"),
				"signatures": "nope",
			}),
			want: ErrStepUnmarshal,
		},
		{
			name: "cbor null",
			step: []byte{0xf6},
			want: ErrStepNotEnoughSigs,
		},
		{
			name: "no signatures",
			step: packWithSignatures(t, body(t, nil, "x"), nil),
			want: ErrStepNotEnoughSigs,
		},
		{
			name: "body is not cbor",
			step: pack(t, []byte{0xff}),
			want: ErrStepBodyUnmarshal,
		},
		{
			name:     "prev of the wrong type",
			existing: [][]byte{first},
			step:     pack(t, body(t, "not a hash", "x")),
			want:     ErrStepBodyUnmarshal,
		},
		{
			name:     "prev as a bare digest",
			existing: [][]byte{first},
			step:     pack(t, body(t, bodyHash(t, first).Digest, "x")),
			want:     ErrStepBodyUnmarshal,
		},
		{
			name:     "prev as a list of numbers",
			existing: [][]byte{first},
			step:     pack(t, body(t, []any{HashSHA512, numbers(bodyHash(t, first).Digest)}, "x")),
			want:     ErrStepBodyUnmarshal,
		},
		{
			name:     "prev with an unsupported algorithm",
			existing: [][]byte{first},
			step:     pack(t, body(t, cbor.RawMessage(cborHash(t, -16, make([]byte, 32))), "x")),
			want:     ErrHashUnsupportedAlgorithm,
		},
		{
			name:     "prev with the wrong length for its algorithm",
			existing: [][]byte{first},
			step:     pack(t, body(t, cbor.RawMessage(cborHash(t, HashSHA384, bodyHash(t, first).Digest)), "x")),
			want:     ErrStepBodyUnmarshal,
		},
		{
			name: "first step with prev",
			step: pack(t, body(t, bodyHash(t, first), "x")),
			want: ErrStepIsFirstWithPrev,
		},
		{
			name:     "later step without prev",
			existing: [][]byte{first},
			step:     firstStep(t, "again"),
			want:     ErrStepMissingPrev,
		},
		{
			name:     "prev that matches nothing",
			existing: [][]byte{first},
			step:     pack(t, body(t, NewHash([]byte("elsewhere")), "x")),
			want:     ErrPrevMismatch,
		},
		{
			name:     "prev that points at an older step",
			existing: [][]byte{first, second},
			step:     nextStep(t, first, "fork"),
			want:     ErrPrevMismatch,
		},
		{
			name:     "SHA-384 prev that points at an older step",
			existing: [][]byte{first, second},
			step:     pack(t, body(t, mustHashOf(t, HashSHA384, bodyOf(t, first)), "fork")),
			want:     ErrPrevMismatch,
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
			name: "first step without a version",
			step: pack(t, bodyWith(t, nil, "x", func(b map[string]any) {
				delete(b, "version")
			})),
			want: ErrStepUnsupportedVersion,
		},
		{
			name: "first step with version 0",
			step: pack(t, bodyWith(t, nil, "x", func(b map[string]any) {
				b["version"] = 0
			})),
			want: ErrStepUnsupportedVersion,
		},
		{
			name: "first step with version 2",
			step: pack(t, bodyWith(t, nil, "x", func(b map[string]any) {
				b["version"] = 2
			})),
			want: ErrStepUnsupportedVersion,
		},
		{
			name:     "later step with version 2, signed by the last step's passkey",
			existing: [][]byte{first},
			step: pack(t, bodyWith(t, bodyHash(t, first), "x", func(b map[string]any) {
				b["version"] = 2
			})),
			want: ErrStepUnsupportedVersion,
		},
		{
			name:     "later step without a version, signed by the last step's passkey",
			existing: [][]byte{first},
			step: pack(t, bodyWith(t, bodyHash(t, first), "x", func(b map[string]any) {
				delete(b, "version")
			})),
			want: ErrStepUnsupportedVersion,
		},
		{
			name: "version is text",
			step: pack(t, bodyWith(t, nil, "x", func(b map[string]any) {
				b["version"] = "1"
			})),
			want: ErrStepBodyUnmarshal,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain, storage := chainWith(tc.existing...)

			err := chain.Append(t.Context(), account, tc.step)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			assertStored(t, storage, account, tc.existing...)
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

	err := chain.Append(t.Context(), "bob", nextStep(t, alice[1], "bob"))
	if !errors.Is(err, ErrStepIsFirstWithPrev) {
		t.Fatalf("got %v, want %v", err, ErrStepIsFirstWithPrev)
	}

	bob := firstStep(t, "bob")
	if err := chain.Append(t.Context(), "bob", bob); err != nil {
		t.Fatalf("Append: %v", err)
	}

	assertStored(t, storage, "alice", alice...)
	assertStored(t, storage, "bob", bob)
}

func TestAppendReportsStorageReadFailure(t *testing.T) {
	storageErr := errors.New("disk on fire")
	storage := &brokenStorage{stepsErr: storageErr}
	chain := NewTrustedPasskeyChain(storage, slog.New(slog.DiscardHandler))

	err := chain.Append(t.Context(), account, firstStep(t, "first"))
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

	err := chain.Append(t.Context(), account, firstStep(t, "first"))
	if !errors.Is(err, storageErr) {
		t.Fatalf("got %v, want %v", err, storageErr)
	}
	if status := statusOf(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
}

func TestAppendReportsCorruptStoredStep(t *testing.T) {
	corrupt := []byte("not a step")
	chain, storage := chainWith(corrupt)

	err := chain.Append(t.Context(), account, pack(t, body(t, NewHash([]byte("elsewhere")), "x")))
	if !errors.Is(err, ErrStoredStepCorrupt) {
		t.Fatalf("got %v, want %v", err, ErrStoredStepCorrupt)
	}
	if status := statusOf(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
	assertStored(t, storage, account, corrupt)
}

func TestAppendLetsOnlyOneConcurrentWriterWin(t *testing.T) {
	const writers = 50
	first := firstStep(t, "first")
	chain, storage := chainWith(first)

	candidates := make([][]byte, writers)
	for i := range writers {
		candidates[i] = nextStep(t, first, fmt.Sprintf("writer-%d", i))
	}

	errs := make([]error, writers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = chain.Append(t.Context(), account, candidates[i])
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
	chain, storage := chainWith(firstStep(t, "first"))

	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				steps, err := chain.Steps(t.Context(), account)
				if err != nil {
					t.Errorf("writer %d: Steps: %v", w, err)
					return
				}
				if len(steps) >= length {
					return
				}
				step, err := buildNext(steps[len(steps)-1], fmt.Sprintf("w%d-%d", w, i))
				if err != nil {
					t.Errorf("writer %d: build step: %v", w, err)
					return
				}
				err = chain.Append(t.Context(), account, step)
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
				err := chain.Append(t.Context(), fmt.Sprintf("account-%d", i), step)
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

func TestAppendChecksSignaturesAgainstPreviousStep(t *testing.T) {
	alice := newTestPasskey("alice")
	bob := newTestPasskey("bob")
	stranger := newTestPasskey("stranger")

	aliceOnly := signed(t, passkeysBody(t, nil, alice), alice)
	aliceAndBob := signed(t, passkeysBody(t, nil, alice, bob), alice)
	garbageKey := firstStepWithKey(t, alice.id, []byte("not a key"))
	offCurveKey := firstStepWithKey(t, alice.id, append([]byte{4}, make([]byte, 64)...))

	toAlice := linkedBody(t, aliceOnly, alice)
	toStranger := linkedBody(t, aliceOnly, stranger)
	fromBoth := linkedBody(t, aliceAndBob, alice, bob)

	cases := []struct {
		name string
		prev []byte
		step []byte
		want error
	}{
		{
			name: "first step is not checked",
			step: packWithSignatures(t, passkeysBody(t, nil, stranger), []Signature{
				{CredentialId: stranger.id, Sig: make([]byte, 64)},
			}),
		},
		{
			name: "signed by a passkey from the previous step",
			prev: aliceOnly,
			step: signed(t, toAlice, alice),
		},
		{
			name: "adding a passkey, signed by the old and the new one",
			prev: aliceOnly,
			step: signed(t, linkedBody(t, aliceOnly, alice, bob), alice, bob),
		},
		{
			name: "signed by one of several trusted passkeys",
			prev: aliceAndBob,
			step: signed(t, fromBoth, bob),
		},
		{
			name: "extra signature from an unknown passkey",
			prev: aliceOnly,
			step: signed(t, toAlice, alice, stranger),
		},
		{
			name: "signed only by a stranger",
			prev: aliceOnly,
			step: signed(t, toStranger, stranger),
			want: ErrStepNotSignedByPrev,
		},
		{
			name: "stranger signing under a trusted credential ID",
			prev: aliceOnly,
			step: packWithSignatures(t, toStranger, []Signature{
				{CredentialId: alice.id, Sig: stranger.sign(toStranger).Sig},
			}),
			want: ErrStepBadSignature,
		},
		{
			name: "trusted signature copied from another step",
			prev: aliceOnly,
			step: packWithSignatures(t, toStranger, []Signature{alice.sign(toAlice)}),
			want: ErrStepBadSignature,
		},
		{
			name: "signature in DER instead of r and s",
			prev: aliceOnly,
			step: packWithSignatures(t, toAlice, []Signature{alice.signDER(toAlice)}),
			want: ErrStepBadSignature,
		},
		{
			name: "signature one byte short",
			prev: aliceOnly,
			step: packWithSignatures(t, toAlice, []Signature{
				{CredentialId: alice.id, Sig: alice.sign(toAlice).Sig[:63]},
			}),
			want: ErrStepBadSignature,
		},
		{
			name: "empty signature",
			prev: aliceOnly,
			step: packWithSignatures(t, toAlice, []Signature{{CredentialId: alice.id}}),
			want: ErrStepBadSignature,
		},
		{
			name: "one good and one bad signature from trusted passkeys",
			prev: aliceAndBob,
			step: packWithSignatures(t, fromBoth, []Signature{
				alice.sign(fromBoth),
				{CredentialId: bob.id, Sig: make([]byte, 64)},
			}),
			want: ErrStepBadSignature,
		},
		{
			name: "previous step lists a key that isn't a key",
			prev: garbageKey,
			step: signed(t, linkedBody(t, garbageKey, alice), alice),
			want: ErrStepBadSignature,
		},
		{
			name: "previous step lists a key that isn't on the curve",
			prev: offCurveKey,
			step: signed(t, linkedBody(t, offCurveKey, alice), alice),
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

			err := chain.Append(t.Context(), account, tc.step)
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
		{ErrUnauthorized, http.StatusUnauthorized, "unauthorized"},
		{ErrMethodNotAllowed, http.StatusMethodNotAllowed, "method_not_allowed"},
		{ErrStoredStepCorrupt, http.StatusInternalServerError, "internal_error"},
		{ErrCouldntGetSteps, http.StatusInternalServerError, "internal_error"},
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
	first := firstStep(f, "first")
	f.Add(nextStep(f, first, "next"))
	f.Add(first)
	f.Add([]byte{})
	f.Add([]byte{0xf6})
	f.Add([]byte("not a step"))

	f.Fuzz(func(t *testing.T, step []byte) {
		chain, storage := chainWith(first)

		err := chain.Append(t.Context(), account, step)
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
	mu    sync.Mutex
	steps map[string][][]byte
}

func (s *memoryStorage) Steps(_ context.Context, account string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte{}, s.steps[account]...), nil
}

func (s *memoryStorage) Append(
	_ context.Context,
	account string,
	n int,
	step []byte,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n != len(s.steps[account]) {
		return ErrStepNotNext
	}
	s.steps[account] = append(s.steps[account], bytes.Clone(step))
	return nil
}

type brokenStorage struct {
	stepsErr    error
	appendErr   error
	appendCalls int
}

func (s *brokenStorage) Steps(context.Context, string) ([][]byte, error) {
	return nil, s.stepsErr
}

func (s *brokenStorage) Append(context.Context, string, int, []byte) error {
	s.appendCalls++
	return s.appendErr
}

func chainWith(existing ...[]byte) (*TrustedPasskeyChain, *memoryStorage) {
	storage := &memoryStorage{steps: map[string][][]byte{}}
	if len(existing) > 0 {
		storage.steps[account] = append([][]byte{}, existing...)
	}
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
		if err := chain.Append(t.Context(), account, step); err != nil {
			t.Fatalf("Append step %d: %v", i, err)
		}
	}
}

func storedSteps(storage *memoryStorage, account string) [][]byte {
	steps, _ := storage.Steps(context.Background(), account)
	return steps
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
		var packed PackedStep
		if err := cbor.Unmarshal(step, &packed); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		var parsed ParsedStepBody
		if err := cbor.Unmarshal(packed.Body, &parsed); err != nil {
			t.Fatalf("step %d body: %v", i, err)
		}
		if i == 0 {
			if parsed.Prev != nil {
				t.Fatalf("first step has prev")
			}
			continue
		}
		if parsed.Prev == nil || !parsed.Prev.Matches(bodyOf(t, steps[i-1])) {
			t.Fatalf("step %d does not link to step %d", i, i-1)
		}
	}
}

func linkedSteps(t testing.TB, n int) [][]byte {
	t.Helper()
	steps := [][]byte{firstStep(t, "step-0")}
	for i := 1; i < n; i++ {
		steps = append(steps, nextStep(t, steps[i-1], fmt.Sprintf("step-%d", i)))
	}
	return steps
}

func firstStep(t testing.TB, label string) []byte {
	t.Helper()
	return pack(t, body(t, nil, label))
}

func nextStep(t testing.TB, prev []byte, label string) []byte {
	t.Helper()
	step, err := buildNext(prev, label)
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	return step
}

// Safe to call from goroutines, unlike the helpers that take a testing.TB.
func buildNext(prev []byte, label string) ([]byte, error) {
	var packed PackedStep
	if err := cbor.Unmarshal(prev, &packed); err != nil {
		return nil, err
	}
	nextBody, err := cbor.Marshal(bodyMap(NewHash(packed.Body), label))
	if err != nil {
		return nil, err
	}
	return cbor.Marshal(PackedStep{
		Body:       nextBody,
		Signatures: []Signature{owner().sign(nextBody)},
	})
}

func stepOfSize(t testing.TB, size int) []byte {
	t.Helper()
	b := body(t, nil, "sized")
	for pad := size; pad >= 0; pad-- {
		step := packWithSignatures(t, b, []Signature{
			{CredentialId: []byte("cred"), Sig: make([]byte, pad)},
		})
		if len(step) == size {
			return step
		}
	}
	t.Fatalf("could not build a step of %d bytes", size)
	return nil
}

func bodyHash(t testing.TB, step []byte) Hash {
	t.Helper()
	return NewHash(bodyOf(t, step))
}

func bodyOf(t testing.TB, step []byte) []byte {
	t.Helper()
	var packed PackedStep
	if err := cbor.Unmarshal(step, &packed); err != nil {
		t.Fatalf("unmarshal step: %v", err)
	}
	return packed.Body
}

func body(t testing.TB, prev any, label string) []byte {
	t.Helper()
	return marshal(t, bodyMap(prev, label))
}

func bodyMap(prev any, label string) map[string]any {
	return map[string]any{
		"version": 1,
		"prev":    prev,
		"passkeys": []any{
			owner().entry(),
			map[string]any{"credential_id": []byte(label)},
		},
	}
}

// Like body, with change applied to the fields before encoding.
func bodyWith(t testing.TB, prev any, label string, change func(map[string]any)) []byte {
	t.Helper()
	fields := bodyMap(prev, label)
	change(fields)
	return marshal(t, fields)
}

func pack(t testing.TB, body []byte) []byte {
	t.Helper()
	return packWithSignatures(t, body, []Signature{owner().sign(body)})
}

func packWithSignatures(t testing.TB, body []byte, sigs []Signature) []byte {
	t.Helper()
	return marshal(t, PackedStep{Body: body, Signatures: sigs})
}

func marshal(t testing.TB, v any) []byte {
	t.Helper()
	data, err := cbor.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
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

type testPasskey struct {
	id     []byte
	key    *ecdsa.PrivateKey
	public []byte
}

// Every step built by the generic helpers lists and is signed by this passkey.
var owner = sync.OnceValue(func() *testPasskey { return newTestPasskey("owner") })

// Panics instead of taking a testing.TB, so goroutines can use it too.
func newTestPasskey(name string) *testPasskey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	public, err := key.PublicKey.ECDH()
	if err != nil {
		panic(err)
	}
	return &testPasskey{id: []byte(name), key: key, public: public.Bytes()}
}

func (p *testPasskey) entry() map[string]any {
	return map[string]any{"credential_id": p.id, "chain_signing_public_key": p.public}
}

// Signs in the r‖s format that Rust and WebCrypto produce, over the step
// label and the body, like the Rust client.
func (p *testPasskey) sign(body []byte) Signature {
	hash := sha256.Sum256(append(append([]byte{}, StepSignLabel...), body...))
	r, s, err := ecdsa.Sign(rand.Reader, p.key, hash[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return Signature{CredentialId: p.id, Sig: sig}
}

func (p *testPasskey) signDER(body []byte) Signature {
	hash := sha256.Sum256(append(append([]byte{}, StepSignLabel...), body...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, hash[:])
	if err != nil {
		panic(err)
	}
	return Signature{CredentialId: p.id, Sig: sig}
}

func passkeysBody(t testing.TB, prev any, listed ...*testPasskey) []byte {
	t.Helper()
	entries := make([]any, len(listed))
	for i, p := range listed {
		entries[i] = p.entry()
	}
	return marshal(t, map[string]any{"version": 1, "prev": prev, "passkeys": entries})
}

func linkedBody(t testing.TB, prev []byte, listed ...*testPasskey) []byte {
	t.Helper()
	return passkeysBody(t, bodyHash(t, prev), listed...)
}

func signed(t testing.TB, body []byte, signers ...*testPasskey) []byte {
	t.Helper()
	sigs := make([]Signature, len(signers))
	for i, p := range signers {
		sigs[i] = p.sign(body)
	}
	return packWithSignatures(t, body, sigs)
}

// First steps aren't checked, so this can store any key.
func firstStepWithKey(t testing.TB, id, key []byte) []byte {
	t.Helper()
	b := marshal(t, map[string]any{
		"version": 1,
		"prev":    nil,
		"passkeys": []any{
			map[string]any{"credential_id": id, "chain_signing_public_key": key},
		},
	})
	return packWithSignatures(t, b, []Signature{{CredentialId: id, Sig: make([]byte, 64)}})
}
