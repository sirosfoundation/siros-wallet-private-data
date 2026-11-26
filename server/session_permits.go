package server

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"time"

	"github.com/fxamacker/cbor/v2"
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

	permit := &ParsedSessionPermit{}

	err := cbor.Unmarshal(data, permit)
	if err != nil {
		return ErrPermitUnmarshal
	}

	parsedData, err := permit.ParsedData()
	if err != nil {
		return ErrPermitDataUnmarshal
	}
	if parsedData.Expired(now.Unix()) {
		return ErrPermitExpired
	}

	if parsedData.ExpiresAt > now.Add(PermitMaxLifeTime).Unix() {
		return ErrPermitTooLongLived
	}

	// check keys
	_, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), parsedData.SigningPublicKey)
	if err != nil {
		return ErrPermitBadKey
	}

	_, err = ecdh.P256().NewPublicKey(parsedData.ECDHPublicKey)
	if err != nil {
		return ErrPermitBadKey
	}

	// check version
	if parsedData.Version != PermitVersion1 {
		return ErrPermitUnsupportedVersion
	}

	// check signature
	steps, err := s.chain.Steps(ctx, account)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCouldntGetSteps, err)
	}
	if len(steps) == 0 {
		return ErrPermitNoChain
	}

	lastStep := PackedStep{}
	err = cbor.Unmarshal(steps[len(steps)-1], &lastStep)
	if err != nil {
		return ErrStoredStepCorrupt
	}

	lastStepBody := ParsedStepBody{}
	err = cbor.Unmarshal(lastStep.Body, &lastStepBody)
	if err != nil {
		return ErrStoredStepCorrupt
	}

	// Find passkey in last step
	passkey := lastStepBody.FindPasskey(parsedData.CredentialID)
	if passkey == nil {
		return ErrPermitNotTrusted
	}

	err = passkey.VerifyChainSignature(PermitSignLabel, permit.Data, permit.Signature)
	if err != nil {
		return ErrPermitBadSignature
	}

	err = s.storage.Store(
		ctx,
		account,
		permit.Hash(),
		parsedData.ExpiresAt,
		data,
	)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCouldntStorePermit, err)
	}

	return nil
}

// Delete a permit
func (s *SessionPermits) DeletePermit(
	ctx context.Context,
	account string,
	hash [32]byte,
) error {
	// todo:
	// some validation here, like if we should delete it.
	// server shouldnt be too strict, but still, consider
	// some checking.
	sessionIDStr := hex.EncodeToString(hash[:])
	err := s.storage.Delete(ctx, account, sessionIDStr)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCouldntDeletePermit, err)
	}

	return nil
}

// ParsePermitHash reads a permit hash sent as hex, for example in a URL. It
// must be exactly 32 bytes: the SHA-256 of the permit's data.
func ParsePermitHash(text string) ([32]byte, error) {
	var hash [32]byte
	decoded, err := hex.DecodeString(text)
	if err != nil || len(decoded) != len(hash) {
		return hash, ErrPermitHashInvalid
	}
	copy(hash[:], decoded)
	return hash, nil
}

func (s *SessionPermits) separateValidAndExpired(permits [][]byte, now int64) ([][]byte, []string) {
	valid := [][]byte{}
	expired := []string{}

	for _, p := range permits {
		permit := &ParsedSessionPermit{}

		// Stored permits were checked by AddPermit, so failing to parse one means
		// storage is broken. Skip it rather than failing every reader.
		err := cbor.Unmarshal(p, permit)
		if err != nil {
			s.logger.Warn("stored permit corrupt", "err", err)
			continue
		}

		data, err := permit.ParsedData()
		if err != nil {
			s.logger.Warn("stored permit data corrupt", "hash", permit.Hash(), "err", err)
			continue
		}

		if data.Expired(now) {
			expired = append(expired, permit.Hash())
			continue
		}

		valid = append(valid, p)
	}

	return valid, expired
}

type ParsedSessionPermit struct {
	Data      []byte `cbor:"data" json:"data"`
	Signature []byte `cbor:"signature" json:"signature"`
}

func (p *ParsedSessionPermit) ParsedData() (*ParsedSessionPermitData, error) {
	d := &ParsedSessionPermitData{}
	err := cbor.Unmarshal(p.Data, d)
	return d, err
}

func (p *ParsedSessionPermit) Hash() string {
	hash := sha256.Sum256(p.Data)
	return hex.EncodeToString(hash[:])
}

type ParsedSessionPermitData struct {
	Version          uint8  `cbor:"version" json:"version"`
	CredentialID     []byte `cbor:"credential_id" json:"credential_id"`
	SigningPublicKey []byte `cbor:"signing_public_key" json:"signing_public_key"`
	ECDHPublicKey    []byte `cbor:"ecdh_public_key" json:"ecdh_public_key"`
	ExpiresAt        int64  `cbor:"expires_at" json:"expires_at"`
}

func (d *ParsedSessionPermitData) Expired(now int64) bool {
	return d.ExpiresAt < now
}
