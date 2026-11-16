package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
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

func TestAppendAcceptsPrevAsByteString(t *testing.T) {
	first := firstStep(t, "first")
	chain, storage := chainWith(first)
	hash := bodyHash(t, first)
	second := pack(t, body(t, hash[:], "second"))

	if err := chain.Append(t.Context(), account, second); err != nil {
		t.Fatalf("Append: %v", err)
	}
	assertStored(t, storage, account, first, second)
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
			name: "first step with prev",
			step: pack(t, body(t, rustPrev(bodyHash(t, first)), "x")),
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
			step:     pack(t, body(t, rustPrev([32]byte{}), "x")),
			want:     ErrPrevMismatch,
		},
		{
			name:     "prev that points at an older step",
			existing: [][]byte{first, second},
			step:     nextStep(t, first, "fork"),
			want:     ErrPrevMismatch,
		},
		{
			name:     "retry of a step that was already saved",
			existing: [][]byte{first, second},
			step:     second,
			want:     ErrPrevMismatch,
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
	if status := MapErrorToStatus(err); status != http.StatusInternalServerError {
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
	if status := MapErrorToStatus(err); status != http.StatusInternalServerError {
		t.Fatalf("got status %d, want 500", status)
	}
}

func TestAppendReportsCorruptStoredStep(t *testing.T) {
	corrupt := []byte("not a step")
	chain, storage := chainWith(corrupt)

	err := chain.Append(t.Context(), account, pack(t, body(t, rustPrev([32]byte{}), "x")))
	if !errors.Is(err, ErrStoredStepCorrupt) {
		t.Fatalf("got %v, want %v", err, ErrStoredStepCorrupt)
	}
	if status := MapErrorToStatus(err); status != http.StatusInternalServerError {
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
		if status := MapErrorToStatus(err); status != http.StatusConflict {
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
				if err != nil && MapErrorToStatus(err) != http.StatusConflict {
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

func TestMapErrorToStatus(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{ErrStepNotNext, http.StatusConflict},
		{ErrPrevMismatch, http.StatusConflict},
		{ErrStepTooLarge, http.StatusBadRequest},
		{ErrStepUnmarshal, http.StatusBadRequest},
		{ErrStepBodyUnmarshal, http.StatusBadRequest},
		{ErrStepNotEnoughSigs, http.StatusBadRequest},
		{ErrStepIsFirstWithPrev, http.StatusBadRequest},
		{ErrStepMissingPrev, http.StatusBadRequest},
		{ErrStoredStepCorrupt, http.StatusInternalServerError},
		{ErrCouldntGetSteps, http.StatusInternalServerError},
		{errors.New("something unexpected"), http.StatusInternalServerError},
		{fmt.Errorf("wrapped: %w", ErrPrevMismatch), http.StatusConflict},
		{fmt.Errorf("wrapped: %w", ErrStepUnmarshal), http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.err.Error(), func(t *testing.T) {
			if got := MapErrorToStatus(tc.err); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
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
		status := MapErrorToStatus(err)
		if status != http.StatusBadRequest && status != http.StatusConflict {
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
		if parsed.Prev == nil || *parsed.Prev != bodyHash(t, steps[i-1]) {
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
	nextBody, err := cbor.Marshal(bodyMap(rustPrev(sha256.Sum256(packed.Body)), label))
	if err != nil {
		return nil, err
	}
	return cbor.Marshal(PackedStep{Body: nextBody, Signatures: fakeSignatures()})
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

func bodyHash(t testing.TB, step []byte) [32]byte {
	t.Helper()
	var packed PackedStep
	if err := cbor.Unmarshal(step, &packed); err != nil {
		t.Fatalf("unmarshal step: %v", err)
	}
	return sha256.Sum256(packed.Body)
}

// Rust's serde writes [u8; 32] as an array of numbers, not a byte string.
func rustPrev(hash [32]byte) []int {
	prev := make([]int, len(hash))
	for i, b := range hash {
		prev[i] = int(b)
	}
	return prev
}

func body(t testing.TB, prev any, label string) []byte {
	t.Helper()
	return marshal(t, bodyMap(prev, label))
}

func bodyMap(prev any, label string) map[string]any {
	return map[string]any{
		"prev": prev,
		"passkeys": []any{
			map[string]any{"credential_id": []byte(label)},
		},
	}
}

func pack(t testing.TB, body []byte) []byte {
	t.Helper()
	return packWithSignatures(t, body, fakeSignatures())
}

func packWithSignatures(t testing.TB, body []byte, sigs []Signature) []byte {
	t.Helper()
	return marshal(t, PackedStep{Body: body, Signatures: sigs})
}

func fakeSignatures() []Signature {
	return []Signature{{CredentialId: []byte("cred"), Sig: []byte("sig")}}
}

func marshal(t testing.TB, v any) []byte {
	t.Helper()
	data, err := cbor.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}
