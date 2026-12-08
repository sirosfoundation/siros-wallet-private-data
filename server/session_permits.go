package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

const PermitSizeLimit = 1024
const PermitMaxLifeTime = 30 * time.Hour // A bit over 24h, just in case
const PermitVersion1 = 1

// PermitSignLabel is put in front of a session permit's data before signing.
// Must match SIGN_PERMIT_LABEL in the Rust client.
var PermitSignLabel = []byte("wallet-session-permit-v1")

type SessionPermitStorage interface {
	// Get all permits for an account, including expired ones
	All(ctx context.Context, account string) ([][]byte, error)
	// Add a new permit to storage. Assuming validation done before
	Store(ctx context.Context, account string, hash string, expiresAt int64, data []byte) error
	// Delete a permit
	Delete(ctx context.Context, account string, hash string) error
}

type SessionPermits struct {
	storage SessionPermitStorage
	chain   *TrustedPasskeyChain
	logger  *slog.Logger
}

func NewSessionPermits(
	storage SessionPermitStorage,
	chain *TrustedPasskeyChain,
	logger *slog.Logger,
) *SessionPermits {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &SessionPermits{
		storage: storage,
		chain:   chain,
		logger:  logger,
	}
}

// Get all permits for an account. Removes expired ones.
func (s *SessionPermits) AllValidPermits(
	ctx context.Context,
	account string,
) ([][]byte, error) {
	storedPermits, err := s.storage.All(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCouldntGetPermits, err)
	}

	valid, expired := s.separateValidAndExpired(storedPermits, time.Now().Unix())

	// Cleanup only: an expired permit that stays stored is skipped again on the
	// next read, so a failed delete isn't worth failing the request.
	for _, hash := range expired {
		err := s.storage.Delete(ctx, account, hash)
		if err != nil {
			s.logger.Warn("failed to delete expired permit", "hash", hash, "err", err)
		}
	}

	return valid, nil
}

// Store a permit
func (s *SessionPermits) AddPermit(
	ctx context.Context,
	account string,
	data []byte,
) error {
	now := time.Now()
	if len(data) > PermitSizeLimit {
		return ErrPermitTooLarge
	}

	coseSign1, claims, err := parsePermit(data)
	if err != nil {
		return err
	}

	s.logger.Debug("permit unmarshaled")

	credentialID, err := base64.RawURLEncoding.Strict().DecodeString(claims.Iss)
	if err != nil {
		return ErrPermitDataUnmarshal
	}

	if claims.Exp < now.Unix() {
		return ErrPermitExpired
	}

	if claims.Exp > now.Add(PermitMaxLifeTime).Unix() {
		return ErrPermitTooLongLived
	}

	_, err = ParseSigningKey(claims.Cnf.Key)
	if err != nil {
		return ErrPermitBadKey
	}

	if _, err := ParseRecipientKey(claims.RecipientKey); err != nil {
		return ErrPermitBadKey
	}

	// check signature
	steps, err := s.chain.Steps(ctx, account)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCouldntGetSteps, err)
	}
	if len(steps) == 0 {
		return ErrPermitNoChain
	}

	var lastStep cose.SignMessage
	err = cbor.Unmarshal(steps[len(steps)-1], &lastStep)
	if err != nil {
		return ErrStoredStepCorrupt
	}

	lastStepBody := ParsedStepBody{}
	err = cbor.Unmarshal(lastStep.Payload, &lastStepBody)
	if err != nil {
		return ErrStoredStepCorrupt
	}

	// Find passkey in last step
	passkeys, err := ParseStepPasskeys(lastStepBody)
	if err != nil {
		return ErrStoredStepCorrupt
	}

	passkey := findPasskey(passkeys, credentialID)
	if passkey == nil {
		return ErrPermitNotTrusted
	}

	verifier, err := passkey.ChainSigningKey.Verifier()
	if err != nil {
		return ErrPermitBadSignature
	}
	if err := coseSign1.Verify(nil, verifier); err != nil {
		return ErrPermitBadSignature
	}

	hash, err := permitHash(coseSign1)
	if err != nil {
		return err
	}

	err = s.storage.Store(
		ctx,
		account,
		hash.String(),
		claims.Exp,
		data,
	)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCouldntStorePermit, err)
	}

	return nil
}

// Delete a permit. Get the hash from a URL with [ParseHashString].
func (s *SessionPermits) DeletePermit(
	ctx context.Context,
	account string,
	hash Hash,
) error {
	// todo:
	// some validation here, like if we should delete it.
	// server shouldnt be too strict, but still, consider
	// some checking.
	err := s.storage.Delete(ctx, account, hash.String())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCouldntDeletePermit, err)
	}

	return nil
}

func (s *SessionPermits) separateValidAndExpired(permits [][]byte, now int64) ([][]byte, []string) {
	valid := [][]byte{}
	expired := []string{}

	for _, p := range permits {
		// Stored permits were checked by AddPermit, so failing to parse one means
		// storage is broken. Skip it rather than failing every reader.
		coseSign1, claims, err := parsePermit(p)
		if err != nil {
			s.logger.Warn("stored permit corrupt", "err", err)
			continue
		}

		hash, err := permitHash(coseSign1)
		if err != nil {
			continue
		}

		if claims.Exp < now {
			expired = append(expired, hash.String())
			continue
		}

		valid = append(valid, p)
	}

	return valid, expired
}

// permitClaims are exactly the claims the client writes. strictDecMode
// refuses any other claim, and duplicates.
type permitClaims struct {
	Iss          string          `cbor:"1,keyasint"`
	Exp          int64           `cbor:"4,keyasint"`
	Cnf          permitCnf       `cbor:"8,keyasint"`
	RecipientKey cbor.RawMessage `cbor:"-65537,keyasint"`
}

// permitCnf is the cnf claim (RFC 8747): one COSE_Key, under 1.
type permitCnf struct {
	Key cbor.RawMessage `cbor:"1,keyasint"`
}

func checkPermitSignature(sign1 *cose.Sign1Message) error {
	alg, err := sign1.Headers.Protected.Algorithm()
	if err != nil {
		return ErrPermitUnreadable
	}
	if _, ok := signAlgs[alg]; !ok {
		return ErrPermitUnreadable
	}
	return nil
}

func parsePermit(data []byte) (*cose.Sign1Message, permitClaims, error) {
	sign1 := &cose.Sign1Message{}
	if err := sign1.UnmarshalCBOR(data); err != nil {
		return nil, permitClaims{}, ErrPermitUnmarshal
	}

	// make sure typ is correct
	err := checkTyp(sign1.Headers.Protected, TypPermitV1)
	if err != nil {
		if errors.Is(err, errUnsupportedVersion) {
			return nil, permitClaims{}, ErrPermitUnsupportedVersion
		}

		return nil, permitClaims{}, ErrPermitUnreadable
	}

	// check signature header (need alg)
	err = checkPermitSignature(sign1)
	if err != nil {
		return nil, permitClaims{}, err
	}

	// make sure we have payload
	if sign1.Payload == nil {
		return nil, permitClaims{}, ErrPermitUnreadable
	}

	// strict claim checks
	var claims permitClaims
	if err := strictDecMode.Unmarshal(sign1.Payload, &claims); err != nil {
		return nil, permitClaims{}, ErrPermitDataUnmarshal
	}

	// a missing claim decodes as empty, so check they're all there
	if claims.Iss == "" || claims.Cnf.Key == nil || claims.RecipientKey == nil {
		return nil, permitClaims{}, ErrPermitDataUnmarshal
	}

	return sign1, claims, nil
}

func permitHash(msg *cose.Sign1Message) (Hash, error) {
	var protected []byte

	err := cbor.Unmarshal(msg.Headers.RawProtected, &protected)
	if err != nil {
		return Hash{}, err
	}

	sigStructure, err := hashEncMode.Marshal([]any{
		"Signature1", protected, []byte{}, msg.Payload,
	})
	if err != nil {
		return Hash{}, err
	}

	return NewHash(sigStructure), nil
}
