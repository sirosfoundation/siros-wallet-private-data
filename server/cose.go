package server

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"strconv"
	"strings"

	cbor "github.com/fxamacker/cbor/v2"
	cose "github.com/veraison/go-cose"
)

// The typs this server reads. Must match Typ in the Rust client.
const (
	TypStepV1   = "application/wallet-step+cose; v=1"
	TypPermitV1 = "application/wallet-session-permit+cwt; v=1"
)

// Internal errors, mapped by callers to their own client errors, so a client
// always gets a code.
var (
	errUnsupportedTyp     = errors.New("unsupported typ")
	errUnsupportedVersion = errors.New("unsupported version")
	errUnsupportedAlg     = errors.New("unsupported algorithm")
	errBadKey             = errors.New("bad key")
)

// strictDecMode refuses duplicate map keys, indefinite lengths and unknown
// struct fields, so an object the client would refuse isn't stored either.
var strictDecMode, _ = cbor.DecOptions{
	DupMapKey:         cbor.DupMapKeyEnforcedAPF,
	IndefLength:       cbor.IndefLengthForbidden,
	ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
}.DecMode()

// typLabel is the COSE `typ` header (RFC 9596).
const typLabel int64 = 16

// checkTyp accepts only `want` exactly. Another version of the same media
// type is told apart from another typ, so a newer client gets a clear error.
func checkTyp(header cose.ProtectedHeader, want string) error {
	text, ok := headerValue(header, typLabel).(string)
	if !ok {
		return errUnsupportedTyp
	}

	if text == want {
		return nil
	}

	if isOtherVersion(text, want) {
		return errUnsupportedVersion
	}

	return errUnsupportedTyp
}

// isOtherVersion is true if `text` is `want`'s media type with a different
// `v=` number. Parts are split on `;` and trimmed, as the client does.
func isOtherVersion(text, want string) bool {
	mediaType, version, ok := mediaTypeAndVersion(text)
	if !ok {
		return false
	}

	wantType, wantVersion, ok := mediaTypeAndVersion(want)
	if !ok || mediaType != wantType {
		return false
	}

	got, err := strconv.ParseUint(version, 10, 8)
	if err != nil {
		return false
	}

	expected, err := strconv.ParseUint(wantVersion, 10, 8)
	if err != nil {
		return false
	}

	return got != expected
}

// headerValue looks a label up whichever integer type the decoder gave it, so
// the lookup doesn't depend on go-cose's decode options.
func headerValue(header map[any]any, label int64) any {
	if value, ok := header[label]; ok {
		return value
	}

	if label >= 0 {
		return header[uint64(label)]
	}

	return nil
}

// mediaTypeAndVersion splits a typ like "application/wallet-step+cose; v=1"
// into its media type and version. Fails unless there are exactly two parts
// and the second starts with `v=`.
func mediaTypeAndVersion(text string) (string, string, bool) {
	parts := strings.Split(text, ";")
	if len(parts) != 2 {
		return "", "", false
	}

	version, ok := strings.CutPrefix(strings.TrimSpace(parts[1]), "v=")
	if !ok {
		return "", "", false
	}

	return strings.TrimSpace(parts[0]), strings.TrimSpace(version), true
}

// Must match SignAlg::ALLOWED in the Rust client.
var signAlgs = map[cose.Algorithm]int64{
	cose.AlgorithmES256: coseCurveP256,
}

// Must match KeyAgreementAlg::ALLOWED in the Rust client.
var recipientAlgs = map[cose.Algorithm]bool{
	algECDHESA256KW: true,
}

// ECDH-ES + A256KW (RFC 9053). go-cose has no constant for it.
const algECDHESA256KW cose.Algorithm = -31

// Must match Curve::ALLOWED in the Rust client.
const (
	coseCurveP256 int64 = 1
	coseCurveP384 int64 = 2
	coseCurveP521 int64 = 3
)

// ecdsaCurves maps a COSE curve to the curve Go checks signing keys on.
var ecdsaCurves = map[int64]elliptic.Curve{
	coseCurveP256: elliptic.P256(),
	coseCurveP384: elliptic.P384(),
	coseCurveP521: elliptic.P521(),
}

// ecdhCurves maps a COSE curve to the curve Go checks recipient keys on.
var ecdhCurves = map[int64]ecdh.Curve{
	coseCurveP256: ecdh.P256(),
	coseCurveP384: ecdh.P384(),
	coseCurveP521: ecdh.P521(),
}

// SigningKey is a public signing key bound to the one alg it's for.
type SigningKey struct {
	Alg cose.Algorithm
	Key *ecdsa.PublicKey
}

// Verifier checks signatures with the key, under its own alg only.
func (k SigningKey) Verifier() (cose.Verifier, error) {
	return cose.NewVerifier(k.Alg, k.Key)
}

// ParseSigningKey reads a `COSE_Key` with its alg. The point must be on the
// alg's curve.
func ParseSigningKey(data []byte) (SigningKey, error) {
	key, err := parseEC2Key(data)
	if err != nil {
		return SigningKey{}, err
	}

	curve, ok := signAlgs[key.alg]
	if !ok {
		return SigningKey{}, errUnsupportedAlg
	}

	if key.curve != curve {
		return SigningKey{}, errBadKey
	}

	public, err := ecdsa.ParseUncompressedPublicKey(ecdsaCurves[curve], key.point)
	if err != nil {
		return SigningKey{}, errBadKey
	}

	return SigningKey{Alg: key.alg, Key: public}, nil
}

// ParseRecipientKey reads a `COSE_Key` with its alg, that content keys are
// locked to. The point must be on the named curve.
func ParseRecipientKey(data []byte) (*ecdh.PublicKey, error) {
	key, err := parseEC2Key(data)
	if err != nil {
		return nil, err
	}

	if !recipientAlgs[key.alg] {
		return nil, errUnsupportedAlg
	}

	public, err := ecdhCurves[key.curve].NewPublicKey(key.point)
	if err != nil {
		return nil, errBadKey
	}

	return public, nil
}

// ec2Key is an EC2 public key as read from a `COSE_Key`, before the caller
// has checked its alg. The point is uncompressed SEC1: 0x04 || x || y.
type ec2Key struct {
	alg   cose.Algorithm
	curve int64
	point []byte
}

// COSE_Key labels (RFC 9052, RFC 9053).
const (
	keyLabelKty int64 = 1
	keyLabelAlg int64 = 3
	keyLabelCrv int64 = -1
	keyLabelX   int64 = -2
	keyLabelY   int64 = -3
	keyLabelD   int64 = -4

	keyTypeEC2 int64 = 2
)

// parseEC2Key reads the shape of an EC2 public key, as the client's
// ec2_from_cose_key does, plus the alg the caller checks.
func parseEC2Key(data []byte) (ec2Key, error) {
	var params map[int64]cbor.RawMessage
	if err := strictDecMode.Unmarshal(data, &params); err != nil {
		return ec2Key{}, errBadKey
	}

	var kty int64
	if !decodeParam(params, keyLabelKty, &kty) || kty != keyTypeEC2 {
		return ec2Key{}, errBadKey
	}

	if _, ok := params[keyLabelD]; ok {
		return ec2Key{}, errBadKey
	}

	var alg int64
	if !decodeParam(params, keyLabelAlg, &alg) {
		return ec2Key{}, errUnsupportedAlg
	}

	var curve int64
	if !decodeParam(params, keyLabelCrv, &curve) {
		return ec2Key{}, errBadKey
	}

	size, ok := coordinateSize(curve)
	if !ok {
		return ec2Key{}, errBadKey
	}

	// y as a bool would be a compressed point, which the client never writes
	var x, y []byte
	if !decodeParam(params, keyLabelX, &x) || !decodeParam(params, keyLabelY, &y) {
		return ec2Key{}, errBadKey
	}

	if len(x) != size || len(y) != size {
		return ec2Key{}, errBadKey
	}

	point := append(append([]byte{0x04}, x...), y...)

	return ec2Key{alg: cose.Algorithm(alg), curve: curve, point: point}, nil
}

// decodeParam decodes one `COSE_Key` parameter into out. False if it's
// missing or not of out's type, which callers treat as a bad key.
func decodeParam(params map[int64]cbor.RawMessage, label int64, out any) bool {
	raw, ok := params[label]
	if !ok {
		return false
	}

	return strictDecMode.Unmarshal(raw, out) == nil
}

// coordinateSize is the size in bytes of x and of y on a COSE curve. False
// for a curve that isn't allowed.
func coordinateSize(curve int64) (int, bool) {
	switch curve {
	case coseCurveP256:
		return 32, true
	case coseCurveP384:
		return 48, true
	case coseCurveP521:
		return 66, true
	default:
		return 0, false
	}
}
