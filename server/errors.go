package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	cbor "github.com/fxamacker/cbor/v2"
)

// Chain client errors
var (
	ErrStepNotNext             = errors.New("step is not next")
	ErrStepTooLarge            = errors.New("step too large")
	ErrStepUnmarshal           = errors.New("step cant be unmarshaled")
	ErrStepBodyUnmarshal       = errors.New("step body cant be unmarshaled")
	ErrStepNotEnoughSigs       = errors.New("step needs at least 1 signature")
	ErrStepIsFirstWithPrev     = errors.New("step is first but has prev")
	ErrPrevMismatch            = errors.New("prev doesn't match")
	ErrStepMissingPrev         = errors.New("step missing prev")
	ErrStepNotSignedByPrev     = errors.New("step not signed by a passkey from the previous step")
	ErrStepBadSignature        = errors.New("step has an invalid signature")
	ErrStepAlreadyAppended     = errors.New("step is already in the chain")
	ErrStepUnsupportedVersion  = errors.New("unsupported step version")
	ErrStepNoPasskeys          = errors.New("step has no passkeys")
	ErrStepDuplicatePasskey    = errors.New("step has duplicate passkey")
	ErrStepPasskeyChanged      = errors.New("step passkey changed")
	ErrStepTooManyNewPasskeys  = errors.New("too many new passkeys")
	ErrStepUnknownSigner       = errors.New("step has unknown signer")
	ErrStepNewPasskeyNotSigned = errors.New("new passkey not signed")
)

// Passkey record client errors
var (
	ErrPasskeyRecordTooLarge   = errors.New("passkey record too large")
	ErrPasskeyRecordUnreadable = errors.New("passkey record cant be read")
	ErrPasskeyRecordMissing    = errors.New("step lists a passkey record that wasn't given")
	ErrPasskeyRecordNotListed  = errors.New("passkey record isn't listed by the step")
)

// Session permit client errors
var (
	ErrPermitTooLarge           = errors.New("permit too large")
	ErrPermitUnmarshal          = errors.New("permit cant be unmarshaled")
	ErrPermitDataUnmarshal      = errors.New("permit data cant be unmarshaled")
	ErrPermitExpired            = errors.New("permit is expired")
	ErrPermitTooLongLived       = errors.New("permit expires too far in the future")
	ErrPermitNoChain            = errors.New("account has no chain to check the permit against")
	ErrPermitNotTrusted         = errors.New("permit signer isn't in the chain's last step")
	ErrPermitBadSignature       = errors.New("permit has an invalid signature")
	ErrPermitBadKey             = errors.New("permit has a bad key")
	ErrPermitUnsupportedVersion = errors.New("unsupported permit version")
)

// Hash client errors
var (
	ErrHashInvalid              = errors.New("hash is invalid")
	ErrHashUnsupportedAlgorithm = errors.New("unsupported hash algorithm")
)

// Request errors
var (
	ErrUnauthorized     = errors.New("unauthorized")
	ErrMethodNotAllowed = errors.New("method not allowed")
)

// Server errors
var (
	ErrStoredStepCorrupt          = errors.New("stored step corrupt")
	ErrCouldntGetSteps            = errors.New("couldn't get steps")
	ErrCouldntGetPasskeyRecords   = errors.New("couldn't get passkey records")
	ErrCouldntGetPermits          = errors.New("couldn't get permits")
	ErrCouldntStorePermit         = errors.New("couldn't store permit")
	ErrCouldntDeletePermit        = errors.New("couldn't delete permit")
)

// What a client gets back for each error: a status and a fixed code to match on.
// Anything not listed is a 500 "internal_error", without details.
var errorResponses = []struct {
	err    error
	status int
	code   string
}{
	{ErrStepNotNext, http.StatusConflict, "step_not_next"},
	{ErrPrevMismatch, http.StatusConflict, "prev_mismatch"},
	{ErrStepAlreadyAppended, http.StatusConflict, "step_already_appended"},
	{ErrStepTooLarge, http.StatusRequestEntityTooLarge, "step_too_large"},
	{ErrStepUnmarshal, http.StatusBadRequest, "step_unreadable"},
	{ErrStepBodyUnmarshal, http.StatusBadRequest, "step_body_unreadable"},
	{ErrStepNotEnoughSigs, http.StatusBadRequest, "step_unsigned"},
	{ErrStepIsFirstWithPrev, http.StatusBadRequest, "first_step_has_prev"},
	{ErrStepMissingPrev, http.StatusBadRequest, "step_missing_prev"},
	{ErrStepNotSignedByPrev, http.StatusBadRequest, "step_not_signed_by_prev"},
	{ErrStepBadSignature, http.StatusBadRequest, "step_bad_signature"},
	{ErrStepNoPasskeys, http.StatusBadRequest, "step_no_passkeys"},
	{ErrStepDuplicatePasskey, http.StatusBadRequest, "step_duplicate_passkey"},
	{ErrStepPasskeyChanged, http.StatusBadRequest, "step_passkey_changed"},
	{ErrStepTooManyNewPasskeys, http.StatusBadRequest, "step_too_many_new_passkeys"},
	{ErrStepUnknownSigner, http.StatusBadRequest, "step_unknown_signer"},
	{ErrStepNewPasskeyNotSigned, http.StatusBadRequest, "step_new_passkey_not_signed"},
	{ErrStepUnsupportedVersion, http.StatusBadRequest, "step_unsupported_version"},
	{ErrPasskeyRecordTooLarge, http.StatusRequestEntityTooLarge, "passkey_record_too_large"},
	{ErrPasskeyRecordUnreadable, http.StatusBadRequest, "passkey_record_unreadable"},
	{ErrPasskeyRecordMissing, http.StatusBadRequest, "passkey_record_missing"},
	{ErrPasskeyRecordNotListed, http.StatusBadRequest, "passkey_record_not_listed"},
	{ErrPermitTooLarge, http.StatusRequestEntityTooLarge, "permit_too_large"},
	{ErrPermitUnmarshal, http.StatusBadRequest, "permit_unreadable"},
	{ErrPermitDataUnmarshal, http.StatusBadRequest, "permit_data_unreadable"},
	{ErrPermitExpired, http.StatusBadRequest, "permit_expired"},
	{ErrPermitTooLongLived, http.StatusBadRequest, "permit_too_long_lived"},
	{ErrPermitNoChain, http.StatusConflict, "permit_no_chain"},
	{ErrPermitNotTrusted, http.StatusBadRequest, "permit_not_trusted"},
	{ErrPermitBadSignature, http.StatusBadRequest, "permit_bad_signature"},
	{ErrPermitBadKey, http.StatusBadRequest, "permit_bad_key"},
	{ErrPermitUnsupportedVersion, http.StatusBadRequest, "permit_unsupported_version"},
	{ErrHashInvalid, http.StatusBadRequest, "hash_invalid"},
	{ErrHashUnsupportedAlgorithm, http.StatusBadRequest, "hash_unsupported_algorithm"},
	{ErrHashUnsupportedAlgorithm, http.StatusBadRequest, "hash_unsupported_alg"},
	{ErrUnauthorized, http.StatusUnauthorized, "unauthorized"},
	{ErrMethodNotAllowed, http.StatusMethodNotAllowed, "method_not_allowed"},
}

func MapError(err error) (status int, code string) {
	for _, r := range errorResponses {
		if errors.Is(err, r.err) {
			return r.status, r.code
		}
	}
	return http.StatusInternalServerError, "internal_error"
}

// WriteError answers with {"error": "<code>"}, in CBOR if the request accepts
// it, otherwise JSON.
func WriteError(w http.ResponseWriter, r *http.Request, err error) (int, error) {
	status, code := MapError(err)
	body := map[string]string{"error": code}

	var data []byte
	if strings.Contains(r.Header.Get("Accept"), "application/cbor") {
		w.Header().Set("Content-Type", "application/cbor")
		data, _ = cbor.Marshal(body)
	} else {
		w.Header().Set("Content-Type", "application/json")
		data, _ = json.Marshal(body)
	}
	w.WriteHeader(status)
	return w.Write(data)
}
