package main

// this file for testing purposes

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"

	privatedata "github.com/sirosfoundation/wallet-private-data/server"
)

const maxStepSize = 64 << 10

func main() {
	chain := privatedata.NewTrustedPasskeyChain(
		&memoryStorage{steps: map[string][][]byte{}},
	)

	mux := http.NewServeMux()

	mux.HandleFunc("GET /private-data/chain", func(w http.ResponseWriter, r *http.Request) {
		account, ok := accountFrom(w, r)
		if !ok {
			return
		}
		steps, err := chain.Steps(r.Context(), account)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(steps)
	})

	mux.HandleFunc("PUT /private-data/chain/{n}", func(w http.ResponseWriter, r *http.Request) {
		account, ok := accountFrom(w, r)
		if !ok {
			return
		}
		n, err := strconv.Atoi(r.PathValue("n"))
		if err != nil {
			http.Error(w, "invalid step number", http.StatusBadRequest)
			return
		}
		step, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxStepSize))
		if err != nil {
			http.Error(w, "step too large", http.StatusRequestEntityTooLarge)
			return
		}
		err = chain.Append(r.Context(), account, n, step)
		switch {
		case errors.Is(err, privatedata.ErrStepNotNext):
			http.Error(w, err.Error(), http.StatusConflict)
		case err != nil:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})

	log.Println("listening on http://localhost:8080")
	log.Fatal(http.ListenAndServe("localhost:8080", cors(mux)))
}

// fake auth: the account is whatever the X-Account header says.
func accountFrom(w http.ResponseWriter, r *http.Request) (string, bool) {
	account := r.Header.Get("X-Account")
	if account == "" {
		http.Error(w, "missing X-Account header", http.StatusUnauthorized)
		return "", false
	}
	return account, true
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
