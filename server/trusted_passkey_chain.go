package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"

	cbor "github.com/fxamacker/cbor/v2"
)

const ChainStepSizeLimit = 64 << 10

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
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key.SigningPublicKey)
	if err != nil {
		return err
	}

	hash := sha256.Sum256(body)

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
	CredentialId     []byte `cbor:"credential_id" json:"credential_id"`
	SigningPublicKey []byte `cbor:"signing_public_key" json:"signing_public_key"`
}

type PackedStep struct {
	Body       []byte      `cbor:"body" json:"body"`
	Signatures []Signature `cbor:"signatures" json:"signatures"`
}

type Signature struct {
	CredentialId []byte `cbor:"credential_id" json:"credential_id"`
	Sig          []byte `cbor:"sig" json:"sig"`
}

// Turn error into HTTP status
func MapErrorToStatus(err error) int {
	switch {
	case errors.Is(err, ErrStepNotNext), errors.Is(err, ErrPrevMismatch):
		return http.StatusConflict
	case
		errors.Is(err, ErrStepTooLarge),
		errors.Is(err, ErrStepUnmarshal),
		errors.Is(err, ErrStepBodyUnmarshal),
		errors.Is(err, ErrStepNotEnoughSigs),
		errors.Is(err, ErrStepIsFirstWithPrev),
		errors.Is(err, ErrStepMissingPrev),
		errors.Is(err, ErrStepNotSignedByPrev),
		errors.Is(err, ErrStepBadSignature):
		return http.StatusBadRequest
	case
		errors.Is(err, ErrStoredStepCorrupt),
		errors.Is(err, ErrCouldntGetSteps):
		return http.StatusInternalServerError
	default:
		return http.StatusInternalServerError
	}
}
