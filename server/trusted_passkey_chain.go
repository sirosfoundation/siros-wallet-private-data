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

	cbor "github.com/fxamacker/cbor/v2"
)

const ChainStepSizeLimit = 64 << 10
const StepVersion1 = 1

// StepSignLabel is put in front of a step body before signing, so a step
// signature can't be reused as any other kind of signature. Must match
// SIGN_STEP_LABEL in the Rust client.
var StepSignLabel = []byte("wallet-step-v1")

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
	if errors.Is(err, ErrHashUnsupportedAlgorithm) {
		c.logger.Debug("prev uses an unsupported hash algorithm", "err", err)
		return ErrHashUnsupportedAlgorithm
	}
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

	// check version
	if parsedBody.Version != StepVersion1 {
		return ErrStepUnsupportedVersion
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
		// Otherwise prev must be the hash of the previous step's body, with
		// whichever algorithm prev names.
		var prevStep PackedStep
		err = cbor.Unmarshal(prevSteps[len(prevSteps)-1], &prevStep)
		if err != nil {
			c.logger.Debug("prev step corrupt")
			return ErrStoredStepCorrupt
		}

		if !parsedBody.Prev.Matches(prevStep.Body) {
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
			err = passkey.VerifyChainSignature(StepSignLabel, packedStep.Body, sig.Sig)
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

type ParsedStepBody struct {
	Version  uint8     `cbor:"version" json:"version"`
	Prev     *Hash     `cbor:"prev" json:"prev"`
	Passkeys []Passkey `cbor:"passkeys" json:"passkeys"`
}

func (b *ParsedStepBody) FindPasskey(id []byte) *Passkey {
	for _, pk := range b.Passkeys {
		if bytes.Equal(pk.CredentialId, id) {
			return &pk
		}
	}
	return nil
}

type Passkey struct {
	CredentialId          []byte `cbor:"credential_id" json:"credential_id"`
	ChainSigningPublicKey []byte `cbor:"chain_signing_public_key" json:"chain_signing_public_key"`
}

// checks an r‖s signature over label || data, made with the passkey's
// chain signing key.
// The label must match the one the client signed with.
func (p *Passkey) VerifyChainSignature(label, data, sig []byte) error {
	if len(sig) != 64 {
		return errBadSignature
	}

	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), p.ChainSigningPublicKey)
	if err != nil {
		return errBadSignature
	}

	hash := sha256.Sum256(append(append([]byte{}, label...), data...))

	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])

	if !ecdsa.Verify(pub, hash[:], r, s) {
		return errBadSignature
	}
	return nil
}

type PackedStep struct {
	Body       []byte      `cbor:"body" json:"body"`
	Signatures []Signature `cbor:"signatures" json:"signatures"`
}

type Signature struct {
	CredentialId []byte `cbor:"credential_id" json:"credential_id"`
	Sig          []byte `cbor:"sig" json:"sig"`
}
