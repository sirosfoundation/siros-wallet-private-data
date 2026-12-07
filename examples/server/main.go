// Command server is a demo backend for the example page: the library's chain
// and permit checks, behind a JSON file and fake auth. Not for production.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"reflect"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	privatedata "github.com/sirosfoundation/siros-wallet-private-data/server"
)

const (
	addr        = "localhost:1337"
	dataFile    = "data.json"
	maxStepSize = 64 << 10
)

var logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))

func main() {
	storage, err := openFileStorage(dataFile)
	if err != nil {
		log.Fatal(err)
	}
	chain := privatedata.NewTrustedPasskeyChain(storage, logger)
	permits := privatedata.NewSessionPermits(storage, chain, logger)
	s := &server{chain: chain, permits: permits}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /private-data/chain", withAccount(s.getSteps))
	mux.HandleFunc("PUT /private-data/chain", withAccount(s.putStep))

	// Writers fetch the permits to find who to encrypt to; a device uploads its
	// own after each passkey login, and deletes it at logout.
	mux.HandleFunc("GET /private-data/permits", withAccount(s.getPermits))
	mux.HandleFunc("PUT /private-data/permits", withAccount(s.putPermit))
	mux.HandleFunc("DELETE /private-data/permits/{hash}", withAccount(s.deletePermit))

	log.Printf("listening on http://%s", addr)
	log.Fatal(http.ListenAndServe(addr, cors(mux)))
}

// ============================================================================
// Handlers
// ============================================================================

type server struct {
	chain   *privatedata.TrustedPasskeyChain
	permits *privatedata.SessionPermits
}

func (s *server) getSteps(w http.ResponseWriter, r *http.Request, account string) {
	steps, err := s.chain.Steps(r.Context(), account)
	if err != nil {
		fail(w, r, err)
		return
	}
	writeRes(w, r, steps)
}

func (s *server) putStep(w http.ResponseWriter, r *http.Request, account string) {
	step, err := readBody(w, r, maxStepSize, privatedata.ErrStepTooLarge)
	if err != nil {
		fail(w, r, err)
		return
	}
	if err := s.chain.Append(r.Context(), account, step); err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) getPermits(w http.ResponseWriter, r *http.Request, account string) {
	permits, err := s.permits.AllValidPermits(r.Context(), account)
	if err != nil {
		fail(w, r, err)
		return
	}
	writeRes(w, r, permits)
}

func (s *server) putPermit(w http.ResponseWriter, r *http.Request, account string) {
	permit, err := readBody(w, r, privatedata.PermitSizeLimit, privatedata.ErrPermitTooLarge)
	if err != nil {
		fail(w, r, err)
		return
	}
	if err := s.permits.AddPermit(r.Context(), account, permit); err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// The permit is named by its hash's text form (base64url).
func (s *server) deletePermit(w http.ResponseWriter, r *http.Request, account string) {
	hash, err := privatedata.ParseHashString(r.PathValue("hash"))
	if err != nil {
		fail(w, r, err)
		return
	}
	if err := s.permits.DeletePermit(r.Context(), account, hash); err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ============================================================================
// HTTP helpers
// ============================================================================

type accountHandler func(w http.ResponseWriter, r *http.Request, account string)

// Fake auth: the account is whatever the client says it is, in the X-Account
// header or the account query parameter. A real backend takes it from the
// session.
func withAccount(next accountHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		account := r.Header.Get("X-Account")
		if account == "" {
			account = r.URL.Query().Get("account")
		}
		if account == "" {
			fail(w, r, privatedata.ErrUnauthorized)
			return
		}
		next(w, r, account)
	}
}

// Reads the body up to `limit` bytes. A larger body gets `tooLarge`, so the
// client sees the library's error code rather than a generic one.
func readBody(w http.ResponseWriter, r *http.Request, limit int64, tooLarge error) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var maxBytes *http.MaxBytesError
	if errors.As(err, &maxBytes) {
		return nil, tooLarge
	}
	return body, err
}

// Answers in CBOR if the client asks for it, JSON otherwise.
func writeRes(w http.ResponseWriter, r *http.Request, value any) {
	contentType, marshal := "application/json", json.Marshal
	if r.Header.Get("Accept") == "application/cbor" {
		contentType, marshal = "application/cbor", cbor.Marshal
	}

	data, err := marshal(value)
	if err != nil {
		fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", contentType)
	_, _ = w.Write(data)
}

// Server errors are logged here, since the client only gets "internal_error".
func fail(w http.ResponseWriter, r *http.Request, err error) {
	if status, _ := privatedata.MapError(err); status >= 500 {
		logger.Error("request failed", "err", err)
	}
	_, _ = privatedata.WriteError(w, r, err)
}

// Lets the example page, served from another localhost port, call this server.
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, DELETE")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Account")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ============================================================================
// File storage
//
// One JSON file holds every account's steps and permits, so the demo keeps
// its state across restarts. Delete the file to start over. Byte slices are
// copied in and out, so callers can't change what's stored.
// ============================================================================

// What's in the file.
type fileData struct {
	// Per account, in chain order.
	Steps map[string][]blob `json:"steps"`
	// Per account, keyed by permit hash.
	Permits map[string]map[string]blob `json:"permits"`
}

// Implements both the chain and the permit storage. Reads come from memory;
// every write is saved before it counts.
type fileStorage struct {
	mu   sync.Mutex
	path string
	data fileData
}

// Loads `path`, or starts empty if it doesn't exist yet.
func openFileStorage(path string) (*fileStorage, error) {
	s := &fileStorage{path: path}

	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(raw, &s.data); err != nil {
			return nil, fmt.Errorf("%s isn't valid storage (delete it to start over): %w", path, err)
		}
	}

	if s.data.Steps == nil {
		s.data.Steps = map[string][]blob{}
	}
	if s.data.Permits == nil {
		s.data.Permits = map[string]map[string]blob{}
	}
	return s, nil
}

func (s *fileStorage) Steps(_ context.Context, account string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	steps := [][]byte{}
	for _, step := range s.data.Steps[account] {
		steps = append(steps, copyBytes(step))
	}
	return steps, nil
}

// Only appends if `n` is the current length, so of two concurrent writers
// only the first wins.
func (s *fileStorage) Append(_ context.Context, account string, n int, step []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	steps := s.data.Steps[account]
	if n != len(steps) {
		return privatedata.ErrStepNotNext
	}

	s.data.Steps[account] = append(steps, copyBytes(step))
	if err := s.save(); err != nil {
		s.data.Steps[account] = steps
		return err
	}
	return nil
}

func (s *fileStorage) All(_ context.Context, account string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := [][]byte{}
	for _, permit := range s.data.Permits[account] {
		all = append(all, copyBytes(permit))
	}
	return all, nil
}

// Storing the same hash again replaces it, so a retried upload succeeds. The
// expiry isn't kept: the library filters expired permits on read. A database
// would store it, to clean up with a query.
func (s *fileStorage) Store(_ context.Context, account, hash string, _ int64, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	permits := s.data.Permits[account]
	if permits == nil {
		permits = map[string]blob{}
		s.data.Permits[account] = permits
	}

	previous, existed := permits[hash]
	permits[hash] = copyBytes(data)
	if err := s.save(); err != nil {
		if existed {
			permits[hash] = previous
		} else {
			delete(permits, hash)
		}
		return err
	}
	return nil
}

func (s *fileStorage) Delete(_ context.Context, account, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous, existed := s.data.Permits[account][hash]
	if !existed {
		return nil
	}

	delete(s.data.Permits[account], hash)
	if err := s.save(); err != nil {
		s.data.Permits[account][hash] = previous
		return err
	}
	return nil
}

// Writes to a temporary file and renames it over the old one, so a crash
// mid-write never leaves a half-written file. Callers hold the lock.
func (s *fileStorage) save() error {
	raw, err := json.MarshalIndent(s.data, "", "\t")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func copyBytes(b []byte) []byte {
	return append([]byte{}, b...)
}

// ============================================================================
// Readable file format
//
// Steps and permits are CBOR, and their hashes and signatures cover the exact
// bytes, so the file keeps them as they came ("raw"). Next to each, "readable"
// shows what's inside, for people. It's rebuilt on every save and ignored on
// load, so editing it changes nothing.
// ============================================================================

// A stored step or permit.
type blob []byte

func (b blob) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Readable any    `json:"readable"`
		Raw      []byte `json:"raw"`
	}{readable(b), b})
}

func (b *blob) UnmarshalJSON(data []byte) error {
	var stored struct {
		Raw []byte `json:"raw"`
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return err
	}
	*b = stored.Raw
	return nil
}

var cborToJSON = must(cbor.DecOptions{
	DefaultMapType: reflect.TypeOf(map[string]any(nil)),
}.DecMode())

func readable(raw []byte) any {
	var value any
	if err := cborToJSON.Unmarshal(raw, &value); err != nil {
		return "not valid CBOR"
	}
	return humanize("", value)
}

// Bytes become hex, nested CBOR (a step's body, a permit's data) is decoded
// too, and expiry times become dates.
func humanize(key string, value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, field := range v {
			out[k] = humanize(k, field)
		}
		return out
	case []any:
		if key == "prev" {
			if hash, ok := asHash(v); ok {
				return hash.String()
			}
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = humanize(key, item)
		}
		return out
	case []byte:
		if key == "body" || key == "data" {
			return readable(v)
		}
		return hex.EncodeToString(v)
	case uint64:
		if key == "expires_at" {
			return time.Unix(int64(v), 0).UTC().Format(time.RFC3339)
		}
	}
	return value
}

// asHash reads a decoded [alg, digest] back as a Hash, with the same checks
// the server uses.
func asHash(pair []any) (privatedata.Hash, bool) {
	data, err := cbor.Marshal(pair)
	if err != nil {
		return privatedata.Hash{}, false
	}
	hash, err := privatedata.ParseHash(data)
	return hash, err == nil
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}
