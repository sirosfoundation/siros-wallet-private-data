package main

// this file for testing purposes

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"sync"

	"github.com/fxamacker/cbor/v2"
	privatedata "github.com/sirosfoundation/siros-wallet-private-data/server"
)

const maxStepSize = 64 << 10

var logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))

func main() {
	chain := privatedata.NewTrustedPasskeyChain(
		&memoryStorage{steps: map[string][][]byte{}},
		logger,
	)

	mux := http.NewServeMux()

	mux.HandleFunc("/private-data/chain", func(w http.ResponseWriter, r *http.Request) {
		method := r.Method
		account, ok := accountFrom(w, r)
		if !ok {
			return
		}

		switch method {
		case "GET":
			steps, err := chain.Steps(r.Context(), account)
			if err != nil {
				fail(w, r, err)
				return
			}

			writeRes(w, r, steps)
		case "PUT":
			step, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxStepSize))
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				fail(w, r, privatedata.ErrStepTooLarge)
				return
			}
			if err != nil {
				fail(w, r, err)
				return
			}

			err = chain.Append(r.Context(), account, step)
			if err != nil {
				fail(w, r, err)
				return
			}

			w.WriteHeader(http.StatusNoContent)
		default:
			fail(w, r, privatedata.ErrMethodNotAllowed)
		}
	})

	log.Println("listening on http://localhost:1337")
	log.Fatal(http.ListenAndServe("localhost:1337", cors(mux)))
}

// Server errors are logged here, since the client only gets "internal_error".
func fail(w http.ResponseWriter, r *http.Request, err error) {
	if status, _ := privatedata.MapError(err); status >= 500 {
		logger.Error("request failed", "err", err)
	}
	_, _ = privatedata.WriteError(w, r, err)
}

func writeRes(w http.ResponseWriter, r *http.Request, value any) {
	switch r.Header.Get("Accept") {
	case "application/cbor":
		writeCBOR(w, value)
	default:
		writeJSON(w, value)
	}
}

func writeCBOR(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/cbor")
	data, _ := cbor.Marshal(value)
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	data, _ := json.Marshal(value)
	_, _ = w.Write(data)
}

// fake auth: the account is whatever the X-Account header says.
func accountFrom(w http.ResponseWriter, r *http.Request) (string, bool) {
	accountHeader := r.Header.Get("X-Account")
	accountParam := r.URL.Query().Get("account")
	if accountHeader == "" && accountParam == "" {
		fail(w, r, privatedata.ErrUnauthorized)
		return "", false
	}

	if accountHeader != "" {
		return accountHeader, true
	}

	return accountParam, true
}

// Lets the demo page on another localhost port call this server.
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, PUT")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Account")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type memoryStorage struct {
	mu    sync.Mutex
	steps map[string][][]byte
}

func (s *memoryStorage) Steps(
	_ context.Context,
	account string,
) ([][]byte, error) {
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
		return privatedata.ErrStepNotNext
	}
	s.steps[account] = append(s.steps[account], append([]byte{}, step...))
	return nil
}
