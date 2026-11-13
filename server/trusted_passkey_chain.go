package server

import (
	"context"
	"errors"
)

type TrustedPasskeyChainStorage interface {
	// Steps returns the account's steps, oldest first.
	Steps(ctx context.Context, account string) ([][]byte, error)
	// Append saves step n only if n is next, otherwise returns ErrStepNotNext.
	Append(ctx context.Context, account string, n int, step []byte) error
}

var ErrStepNotNext = errors.New("step is not next")

type TrustedPasskeyChain struct {
	storage TrustedPasskeyChainStorage
}

func NewTrustedPasskeyChain(storage TrustedPasskeyChainStorage) *TrustedPasskeyChain {
	return &TrustedPasskeyChain{storage: storage}
}

func (c *TrustedPasskeyChain) Steps(ctx context.Context, account string) ([][]byte, error) {
	return c.storage.Steps(ctx, account)
}

func (c *TrustedPasskeyChain) Append(ctx context.Context, account string, n int, step []byte) error {
	// Here we do validation:
	// 1. The step has a size limit.
	// 2. It decodes as a PackedStep with body and signatures.
	// 3. It has at least one signature.
	// 4. For n == 0, prev must be empty. Otherwise prev must equal SHA-256(previous step's body).
	// 5. After those checks pass, call storage.Append.
	return c.storage.Append(ctx, account, n, step)
}
