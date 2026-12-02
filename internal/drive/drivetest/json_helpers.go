package drivetest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/jonreyna/neutron/internal/drive/api"
)

const (
	// maxRequestBodyBytes caps decoded JSON request bodies in the fake
	// server.
	maxRequestBodyBytes = 4 << 20
	// minJSONObjectLen is the shortest possible JSON object ("{}").
	minJSONObjectLen = 2
)

// writeOK writes an HTTP 200 Proton JSON response combining code with
// payload's JSON fields.
func writeOK(w http.ResponseWriter, code api.Code, payload any) {

	body, err := marshalWithCode(code, payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	//nolint:errcheck,gosec // G104: test server write error cannot be recovered
	w.Write(body)
}

// writeError writes a Proton JSON error response with the given HTTP status,
// Proton code, message, and optional Details object.
func writeError(w http.ResponseWriter, status int, code api.Code, msg string, details any) {

	payload := map[string]any{
		"Code":  code,
		"Error": msg,
	}
	if details != nil {
		payload["Details"] = details
	}

	body, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	//nolint:errcheck,gosec // G104: test server write error cannot be recovered
	w.Write(body)
}

// writeConflict writes a Proton Code 2500 conflict response carrying
// ConflictErrorDetailsDto fields derived from existing.
func writeConflict(w http.ResponseWriter, status int, existing *nodeRecord) {

	details := map[string]any{
		"ConflictLinkID": existing.link.LinkID,
	}
	if existing.activeRevID != "" {
		details["ConflictRevisionID"] = existing.activeRevID
	}

	if existing.draftRevID != "" {
		details["ConflictDraftRevisionID"] = existing.draftRevID
		details["RevisionID"] = existing.draftRevID
	}

	if existing.draftClientUID != "" {
		details["ConflictDraftClientUID"] = existing.draftClientUID
	}

	writeError(w, status, api.CodeAlreadyExists, "a file or folder with that name already exists", details)
}

// decodeJSON reads and unmarshals r.Body into dst, writing a 400 error if
// decoding fails.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {

	data, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, api.CodeInvalidValue, "read request body failed", nil)
		return false
	}

	if err := json.Unmarshal(data, dst); err != nil {
		writeError(w, http.StatusBadRequest, api.CodeInvalidValue, "invalid json body", nil)
		return false
	}

	return true
}

// marshalWithCode serializes payload (a JSON object or nil) with a top-level
// Proton Code field prepended.
func marshalWithCode(code api.Code, payload any) ([]byte, error) {

	codeStr := strconv.Itoa(int(code))
	if payload == nil {
		return []byte(`{"Code":` + codeStr + `}`), nil
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal response payload: %w", err)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < minJSONObjectLen || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return nil, fmt.Errorf("%w: payload is not a JSON object", errStrictValidation)
	}

	inner := bytes.TrimSpace(trimmed[1 : len(trimmed)-1])
	if len(inner) == 0 {
		return []byte(`{"Code":` + codeStr + `}`), nil
	}

	var buf bytes.Buffer
	buf.WriteString(`{"Code":`)
	buf.WriteString(codeStr)
	buf.WriteByte(',')
	buf.Write(inner)
	buf.WriteByte('}')

	return buf.Bytes(), nil
}
