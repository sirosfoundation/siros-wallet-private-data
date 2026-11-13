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

func (c *TrustedPasskeyChain) Steps(ctx context.Context, account string) ([][]byte, error) {
	return c.storage.Steps(ctx, account)
}

func (c *TrustedPasskeyChain) Append(ctx context.Context, account string, n int, step []byte) error {
	return c.storage.Append(ctx, account, n, step)
}
