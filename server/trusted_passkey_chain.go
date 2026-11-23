package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strings"

	cbor "github.com/fxamacker/cbor/v2"
)

const ChainStepSizeLimit = 64 << 10

// StepSignLabel is put in front of a step body before signing, so a step
// signature can't be reused as any other kind of signature. Must match
// SIGN_STEP_LABEL in the Rust client.
var StepSignLabel = []byte("wallet-step-v1")

// Client errors
var (
	ErrStepNotNext         = errors.New("step is not next")
	ErrStepTooLarge        = errors.New("step too large")
	ErrStepUnmarshal       = errors.New("step cant be unmarshaled")
	ErrStepBodyUnmarshal   = errors.New("step body cant be unmarshaled")
	ErrStepNotEnoughSigs   = errors.New("step needs at least 1 signature")
	ErrStepIsFirstWithPrev = errors.New("step is first but has prev")
	ErrPrevMismatch        = errors.New("prev doesn't match")
	ErrStepMissingPrev     = errors.New("step missing prev")
	ErrStepNotSignedByPrev = errors.New("step not signed by a passkey from the previous step")
	ErrStepBadSignature    = errors.New("step has an invalid signature")
	ErrStepAlreadyAppended = errors.New("step is already in the chain")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrMethodNotAllowed    = errors.New("method not allowed")
)

// Server errors
var (
	ErrStoredStepCorrupt = errors.New("stored step corrupt")
	ErrCouldntGetSteps   = errors.New("couldn't get steps")
)

type TrustedPasskeyChainStorage interface {
	// Steps returns the account's steps, oldest first.
	Steps(ctx context.Context, account string) ([][]byte, error)
	// Append saves step n only if n is next, otherwise returns [ErrStepNotNext].
	// Must never return nil before durably storing the step.
	Append(ctx context.Context, account string, n int, step []byte) error
}

type TrustedPasskeyChain struct {
	storage TrustedPasskeyChainStorage
	logger  *slog.Logger
}

func NewTrustedPasskeyChain(
	storage TrustedPasskeyChainStorage,
	logger *slog.Logger,
) *TrustedPasskeyChain {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &TrustedPasskeyChain{
		storage: storage,
		logger:  logger,
	}
}

func (c *TrustedPasskeyChain) Steps(
	ctx context.Context,
	account string,
) ([][]byte, error) {
	return c.storage.Steps(ctx, account)
}

func (c *TrustedPasskeyChain) Append(
	ctx context.Context,
	account string,
	step []byte,
) error {
	// Make sure it isn't too large
	if len(step) > ChainStepSizeLimit {
		c.logger.Debug("step too large")
		return ErrStepTooLarge
	}

	// Should be able to unmarshal it as PackedStep
	var packedStep PackedStep
	err := cbor.Unmarshal(step, &packedStep)
	if err != nil {
		c.logger.Debug("step unmarshal failed", "err", err)
		return ErrStepUnmarshal
	}

	c.logger.Debug("step unmarshaled")

	// Needs at least one signature
	if len(packedStep.Signatures) < 1 {
		c.logger.Debug("not enough sigs")
		return ErrStepNotEnoughSigs
	}

	c.logger.Debug("Step has sigs", "count", len(packedStep.Signatures))

	// Should be able to unmarshal body
	var parsedBody ParsedStepBody
	err = cbor.Unmarshal(packedStep.Body, &parsedBody)
	if err != nil {
		c.logger.Debug("body unmarshal failed", "err", err)
		return ErrStepBodyUnmarshal
	}

	c.logger.Debug("body parsed")

	// Get previous steps for prev check
	prevSteps, err := c.storage.Steps(ctx, account)
	if err != nil {
		c.logger.Debug("couldn't get steps", "err", err)
		return fmt.Errorf("%w: %w", ErrCouldntGetSteps, err)
	}

	// Number of previous steps
	n := len(prevSteps)

	c.logger.Debug("prev steps count", "n", n)

	// A retry of a step that was already saved.
	for _, stored := range prevSteps {
		if bytes.Equal(stored, step) {
			c.logger.Debug("step already appended")
			return ErrStepAlreadyAppended
		}
	}

	if n == 0 {
		// If first step, prev must be nil
		if parsedBody.Prev != nil {
			c.logger.Debug("first step has prev")
			return ErrStepIsFirstWithPrev
		}
	} else {
		if parsedBody.Prev == nil {
			c.logger.Debug("missing prev")
			return ErrStepMissingPrev
		}
		// Otherwise prev must equal SHA-256(previous step's body).
		var prevStep PackedStep
		err = cbor.Unmarshal(prevSteps[len(prevSteps)-1], &prevStep)
		if err != nil {
			c.logger.Debug("prev step corrupt")
			return ErrStoredStepCorrupt
		}

		if *parsedBody.Prev != sha256.Sum256(prevStep.Body) {
			c.logger.Debug("prev mismatch")
			return ErrPrevMismatch
		}

		var prevBody ParsedStepBody
		err = cbor.Unmarshal(prevStep.Body, &prevBody)
		if err != nil {
			c.logger.Debug("prev body unmarshal failed", "err", err)
			return ErrStoredStepCorrupt
		}

		// it must also be signed by a key from prev step
		prevKeys := prevBody.Passkeys
		sigs := packedStep.Signatures

		trustedSigners := 0
		for _, sig := range sigs {
			found := false
			var passkey Passkey
			for _, key := range prevKeys {
				if bytes.Equal(sig.CredentialId, key.CredentialId) {
					found = true
					passkey = key
					break
				}
			}

			if !found {
				c.logger.Debug("sig not from prev key")
				continue
			}

			// also verify the signatures
			err = verifyBodySignature(passkey, sig, packedStep.Body)
			if err != nil {
				return ErrStepBadSignature
			}
			trustedSigners++
		}
		if trustedSigners == 0 {
			return ErrStepNotSignedByPrev
		}
	}

	c.logger.Debug("step validated, saving...")

	// After those checks pass, call storage.Append.
	return c.storage.Append(ctx, account, n, step)
}

func verifyBodySignature(key Passkey, sig Signature, body []byte) error {
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key.ChainSigningPublicKey)
	if err != nil {
		return err
	}

	hash := sha256.Sum256(append(append([]byte{}, StepSignLabel...), body...))

	if len(sig.Sig) != 64 {
		return ErrStepBadSignature
	}

	r := new(big.Int).SetBytes(sig.Sig[:len(sig.Sig)/2])
	s := new(big.Int).SetBytes(sig.Sig[len(sig.Sig)/2:])

	ok := ecdsa.Verify(pub, hash[:], r, s)
	if !ok {
		return ErrStepBadSignature
	}
	return nil
}

type ParsedStepBody struct {
	Prev     *[32]byte `cbor:"prev" json:"prev"`
	Passkeys []Passkey `cbor:"passkeys" json:"passkeys"`
}

type Passkey struct {
	CredentialId          []byte `cbor:"credential_id" json:"credential_id"`
	ChainSigningPublicKey []byte `cbor:"chain_signing_public_key" json:"chain_signing_public_key"`
}

type PackedStep struct {
	Body       []byte      `cbor:"body" json:"body"`
	Signatures []Signature `cbor:"signatures" json:"signatures"`
}

type Signature struct {
	CredentialId []byte `cbor:"credential_id" json:"credential_id"`
	Sig          []byte `cbor:"sig" json:"sig"`
}

// What a client gets back for each error: a status and a fixed code to match on.
// Anything not listed is a 500 "internal_error", without details.
var errorResponses = []struct {
	err    error
	status int
	code   string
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
}

func MapError(err error) (status int, code string) {
	for _, r := range errorResponses {
		if errors.Is(err, r.err) {
			return r.status, r.code
		}
	}
	return http.StatusInternalServerError, "internal_error"
}

// WriteError answers with {"error": "<code>"}, in CBOR if the request accepts
// it, otherwise JSON.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := MapError(err)
	body := map[string]string{"error": code}

	var data []byte
	if strings.Contains(r.Header.Get("Accept"), "application/cbor") {
		w.Header().Set("Content-Type", "application/cbor")
		data, _ = cbor.Marshal(body)
	} else {
		w.Header().Set("Content-Type", "application/json")
		data, _ = json.Marshal(body)
	}
	w.WriteHeader(status)
	w.Write(data)
}
