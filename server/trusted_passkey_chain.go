package privatedata

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"

	cbor "github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

const ChainStepSizeLimit = 64 << 10

const PasskeyRecordSizeLimit = 16 << 10

type TrustedPasskeyChainStorage interface {
	// Steps returns the account's steps, oldest first.
	Steps(ctx context.Context, account string) ([][]byte, error)
	// PasskeyRecords returns every passkey record stored for the account, in
	// any order.
	PasskeyRecords(ctx context.Context, account string) ([][]byte, error)
	// Append saves step n and the passkey records it adds, all or nothing,
	// only if n is next, otherwise returns [ErrStepNotNext].
	// Must never return nil before durably storing them.
	Append(ctx context.Context, account string, n int, step []byte, records [][]byte) error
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

// PasskeyRecords returns the records the account's steps list. Clients load
// the chain from the steps and these together.
func (c *TrustedPasskeyChain) PasskeyRecords(
	ctx context.Context,
	account string,
) ([][]byte, error) {
	return c.storage.PasskeyRecords(ctx, account)
}

// Append checks step against the account's chain and saves it, with the
// passkey records it adds. records may also hold records already stored;
// those aren't stored again.
func (c *TrustedPasskeyChain) Append(
	ctx context.Context,
	account string,
	step []byte,
	records [][]byte,
) error {
	// Make sure it isn't too large
	if len(step) > ChainStepSizeLimit {
		c.logger.Debug("step too large")
		return ErrStepTooLarge
	}

	for _, record := range records {
		if len(record) > PasskeyRecordSizeLimit {
			c.logger.Debug("passkey record too large")
			return ErrPasskeyRecordTooLarge
		}
	}

	// Should be able to unmarshal
	var coseSign cose.SignMessage
	err := cbor.Unmarshal(step, &coseSign)
	if err != nil {
		c.logger.Debug("step unmarshal failed", "err", err)
		return ErrStepUnmarshal
	}

	// check typ
	err = checkTyp(coseSign.Headers.Protected, TypStepV1)
	if err != nil {
		if errors.Is(err, errUnsupportedVersion) {
			return ErrStepUnsupportedVersion
		}

		return ErrStepUnmarshal
	}

	// check signature headers (need alg)
	for _, sig := range coseSign.Signatures {
		alg, err := sig.Headers.Protected.Algorithm()
		if err != nil {
			return ErrStepUnmarshal
		}

		_, ok := signAlgs[alg]
		if !ok {
			return ErrStepUnmarshal
		}
	}

	// make sure we have payload
	if coseSign.Payload == nil {
		return ErrStepUnmarshal
	}

	c.logger.Debug("step unmarshaled")

	// Needs at least one signature
	if len(coseSign.Signatures) < 1 {
		c.logger.Debug("not enough sigs")
		return ErrStepNotEnoughSigs
	}

	c.logger.Debug("Step has sigs", "count", len(coseSign.Signatures))

	// Should be able to unmarshal body
	var parsedBody ParsedStepBody
	err = strictDecMode.Unmarshal(coseSign.Payload, &parsedBody)
	if errors.Is(err, ErrHashUnsupportedAlgorithm) {
		c.logger.Debug("prev uses an unsupported hash algorithm", "err", err)
		return ErrHashUnsupportedAlgorithm
	}
	if err != nil {
		c.logger.Debug("body unmarshal failed", "err", err)
		return ErrStepBodyUnmarshal
	}

	c.logger.Debug("body parsed")

	// refuse an empty passkey list
	if len(parsedBody.PasskeyRecords) == 0 {
		return ErrStepNoPasskeys
	}

	// every given record must be one the step lists, so nothing stray is
	// stored
	for _, record := range records {
		if findRecord(parsedBody.PasskeyRecords, record) < 0 {
			c.logger.Debug("passkey record not listed")
			return ErrPasskeyRecordNotListed
		}
	}

	// Get previous steps for prev check
	prevSteps, err := c.storage.Steps(ctx, account)
	if err != nil {
		c.logger.Debug("couldn't get steps", "err", err)
		return fmt.Errorf("%w: %w", ErrCouldntGetSteps, err)
	}

	storedRecords, err := c.storage.PasskeyRecords(ctx, account)
	if err != nil {
		c.logger.Debug("couldn't get passkey records", "err", err)
		return fmt.Errorf("%w: %w", ErrCouldntGetPasskeyRecords, err)
	}

	// resolve the step's passkeys from the stored records and the new ones
	passkeys, err := resolvePasskeys(
		parsedBody.PasskeyRecords,
		append(append([][]byte{}, storedRecords...), records...),
	)
	if err != nil {
		c.logger.Debug("bad passkey record", "err", err)
		return err
	}

	// refuse two passkeys with the same CredentialID
	seen := map[string]bool{}
	for _, key := range passkeys {
		if seen[string(key.CredentialID)] {
			return ErrStepDuplicatePasskey
		}
		seen[string(key.CredentialID)] = true
	}

	// Number of previous steps
	n := len(prevSteps)

	c.logger.Debug("prev steps count", "n", n)

	// A retry of a step that was already saved. Compared by what the step's
	// hash covers, not its bytes.
	newInput, err := stepHashInput(&coseSign)
	if err != nil {
		return ErrStepUnmarshal
	}

	for _, stored := range prevSteps {
		var storedStep cose.SignMessage
		if err := cbor.Unmarshal(stored, &storedStep); err != nil {
			return ErrStoredStepCorrupt
		}

		storedInput, err := stepHashInput(&storedStep)
		if err != nil {
			return ErrStoredStepCorrupt
		}

		if bytes.Equal(storedInput, newInput) {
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

		sigs := coseSign.Signatures
		signed := map[string]bool{}

		for _, sig := range sigs {
			kid, ok := headerValue(sig.Headers.Protected, cose.HeaderLabelKeyID).([]byte)
			if !ok {
				return ErrStepUnknownSigner
			}

			passkey := findPasskey(passkeys, kid)
			if passkey == nil {
				return ErrStepUnknownSigner
			}

			err := verifyStepSignature(&coseSign, sig, passkey.ChainSigningKey)
			if err != nil {
				return ErrStepBadSignature
			}
			signed[string(kid)] = true
		}

		// Every passkey is new in a first step, so each must prove it holds
		// its chain signing key, as a new passkey in a later step does.
		for _, passkey := range passkeys {
			if !signed[string(passkey.CredentialID)] {
				return ErrStepNewPasskeyNotSigned
			}
		}
	} else {
		if parsedBody.Prev == nil {
			c.logger.Debug("missing prev")
			return ErrStepMissingPrev
		}
		// Otherwise prev must be the hash of the previous step's body, with
		// whichever algorithm prev names.
		var prevStep cose.SignMessage
		err = cbor.Unmarshal(prevSteps[len(prevSteps)-1], &prevStep)
		if err != nil {
			c.logger.Debug("prev step corrupt")
			return ErrStoredStepCorrupt
		}

		hashInput, err := stepHashInput(&prevStep)
		if err != nil {
			return ErrStoredStepCorrupt
		}

		if !parsedBody.Prev.Matches(hashInput) {
			c.logger.Debug("prev mismatch")
			return ErrPrevMismatch
		}

		var prevBody ParsedStepBody
		err = cbor.Unmarshal(prevStep.Payload, &prevBody)
		if err != nil {
			c.logger.Debug("prev body unmarshal failed", "err", err)
			return ErrStoredStepCorrupt
		}

		// the previous step's passkeys come from the stored records only
		prevKeys, err := resolvePasskeys(prevBody.PasskeyRecords, storedRecords)
		if err != nil {
			c.logger.Debug("bad passkey record in stored step", "err", err)
			return ErrStoredStepCorrupt
		}

		// a passkey in both steps must keep the same record
		for _, key := range prevKeys {
			for _, k := range passkeys {
				if bytes.Equal(key.CredentialID, k.CredentialID) && !bytes.Equal(key.Raw, k.Raw) {
					return ErrStepPasskeyChanged
				}
			}
		}

		// at most one passkey may be new
		newCount := 0
		var newPasskey *StepPasskey

		for _, k := range passkeys {
			if findPasskey(prevKeys, k.CredentialID) == nil {
				newCount++
				newPasskey = &k
			}
		}

		if newCount > 1 {
			return ErrStepTooManyNewPasskeys
		}

		// it must also be signed by a key from prev step
		sigs := coseSign.Signatures

		trustedSigners := 0
		newPasskeySigned := false
		for _, sig := range sigs {
			kid, ok := headerValue(sig.Headers.Protected, cose.HeaderLabelKeyID).([]byte)
			if !ok {
				return ErrStepUnknownSigner
			}

			if newPasskey != nil && bytes.Equal(kid, newPasskey.CredentialID) {
				if err := verifyStepSignature(&coseSign, sig, newPasskey.ChainSigningKey); err != nil {
					return ErrStepBadSignature
				}
				newPasskeySigned = true
				continue
			}

			passkey := findPasskey(prevKeys, kid)
			if passkey == nil {
				return ErrStepUnknownSigner
			}

			// also verify the signatures
			if err := verifyStepSignature(&coseSign, sig, passkey.ChainSigningKey); err != nil {
				return ErrStepBadSignature
			}

			trustedSigners++
		}

		if newPasskey != nil && !newPasskeySigned {
			return ErrStepNewPasskeyNotSigned
		}

		if trustedSigners == 0 {
			return ErrStepNotSignedByPrev
		}
	}

	c.logger.Debug("step validated, saving...")

	// only store records the account doesn't already have
	var newRecords [][]byte
	for _, record := range records {
		if !containsBytes(storedRecords, record) && !containsBytes(newRecords, record) {
			newRecords = append(newRecords, record)
		}
	}

	// After those checks pass, call storage.Append.
	return c.storage.Append(ctx, account, n, step, newRecords)
}

type ParsedStepBody struct {
	Prev           *Hash  `cbor:"prev" json:"prev"`
	PasskeyRecords []Hash `cbor:"passkey_records" json:"passkey_records"`
}

type StepPasskey struct {
	CredentialID    []byte
	ChainSigningKey SigningKey
	Raw             []byte // the record's bytes, to spot a changed passkey
}

// rawPasskey is a passkey entry as it is in the CBOR. Every field the client
// writes must be there
type rawPasskey struct {
	CredentialID                    *[]byte         `cbor:"credential_id"`
	PrfInput                        *[]byte         `cbor:"prf_input"`
	HkdfInput                       *[]byte         `cbor:"hkdf_input"`
	ChainSigningKey                 cbor.RawMessage `cbor:"chain_signing_key"`
	ChainSigningPrivateKeyEncrypted *[]byte         `cbor:"chain_signing_private_key_encrypted"`
	RecipientKey                    cbor.RawMessage `cbor:"recipient_key"`
	RecipientPrivateKeyEncrypted    *[]byte         `cbor:"recipient_private_key_encrypted"`
}

// passkeyDecMode refuses a field written twice, as the client does, but
// ignores unknown fields, so later versions can add some.
var passkeyDecMode, _ = cbor.DecOptions{
	DupMapKey:   cbor.DupMapKeyEnforcedAPF,
	IndefLength: cbor.IndefLengthForbidden,
}.DecMode()

// errMissingField is returned by ParsePasskeyRecord for an incomplete record.
var errMissingField = errors.New("passkey record is missing a field")

// ParsePasskeyRecord reads one passkey record. Fields this version doesn't
// know are ignored, so later versions can add some.
func ParsePasskeyRecord(record []byte) (StepPasskey, error) {
	var raw rawPasskey
	if err := passkeyDecMode.Unmarshal(record, &raw); err != nil {
		return StepPasskey{}, fmt.Errorf("%w: %w", ErrPasskeyRecordUnreadable, err)
	}

	if raw.CredentialID == nil || raw.PrfInput == nil || raw.HkdfInput == nil ||
		raw.ChainSigningPrivateKeyEncrypted == nil || raw.RecipientPrivateKeyEncrypted == nil {
		return StepPasskey{}, fmt.Errorf("%w: %w", ErrPasskeyRecordUnreadable, errMissingField)
	}

	signingKey, err := ParseSigningKey(raw.ChainSigningKey)
	if err != nil {
		return StepPasskey{}, fmt.Errorf("%w: %w", ErrPasskeyRecordUnreadable, err)
	}

	if _, err := ParseRecipientKey(raw.RecipientKey); err != nil {
		return StepPasskey{}, fmt.Errorf("%w: %w", ErrPasskeyRecordUnreadable, err)
	}

	return StepPasskey{
		CredentialID:    *raw.CredentialID,
		ChainSigningKey: signingKey,
		Raw:             record,
	}, nil
}

// resolvePasskeys finds the record each hash names among records, and reads
// it. A step is signed over the hashes, so only a record whose bytes match
// is used.
func resolvePasskeys(hashes []Hash, records [][]byte) ([]StepPasskey, error) {
	var keys []StepPasskey
	for _, hash := range hashes {
		var found []byte
		for _, record := range records {
			if hash.Matches(record) {
				found = record
				break
			}
		}
		if found == nil {
			return nil, ErrPasskeyRecordMissing
		}

		key, err := ParsePasskeyRecord(found)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// findRecord returns the index of the hash in hashes that names record, or
// -1.
func findRecord(hashes []Hash, record []byte) int {
	for i, hash := range hashes {
		if hash.Matches(record) {
			return i
		}
	}
	return -1
}

func containsBytes(list [][]byte, b []byte) bool {
	for _, item := range list {
		if bytes.Equal(item, b) {
			return true
		}
	}
	return false
}

// headPasskeys returns the passkeys the account's last step lists, or nil
// if it has no steps.
func (c *TrustedPasskeyChain) headPasskeys(
	ctx context.Context,
	account string,
) ([]StepPasskey, error) {
	steps, err := c.storage.Steps(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCouldntGetSteps, err)
	}
	if len(steps) == 0 {
		return nil, nil
	}

	records, err := c.storage.PasskeyRecords(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCouldntGetPasskeyRecords, err)
	}

	var lastStep cose.SignMessage
	if err := cbor.Unmarshal(steps[len(steps)-1], &lastStep); err != nil {
		return nil, ErrStoredStepCorrupt
	}

	var body ParsedStepBody
	if err := cbor.Unmarshal(lastStep.Payload, &body); err != nil {
		return nil, ErrStoredStepCorrupt
	}

	passkeys, err := resolvePasskeys(body.PasskeyRecords, records)
	if err != nil {
		return nil, ErrStoredStepCorrupt
	}
	return passkeys, nil
}

// what a step's hash covers (protected header, body)
func stepHashInput(msg *cose.SignMessage) ([]byte, error) {
	var protected []byte
	if err := cbor.Unmarshal(msg.Headers.RawProtected, &protected); err != nil {
		return nil, err
	}

	return hashEncMode.Marshal([][]byte{protected, msg.Payload})
}

// verifyStepSignature checks one signature on a step with a passkey's key.
func verifyStepSignature(msg *cose.SignMessage, sig *cose.Signature, key SigningKey) error {
	verifier, err := key.Verifier()
	if err != nil {
		return err
	}

	return sig.Verify(verifier, msg.Headers.RawProtected, msg.Payload, nil)
}

// findPasskey finds the passkey with the given kid in the list
func findPasskey(list []StepPasskey, kid []byte) *StepPasskey {
	for _, k := range list {
		if bytes.Equal(k.CredentialID, kid) {
			return &k
		}
	}
	return nil
}
