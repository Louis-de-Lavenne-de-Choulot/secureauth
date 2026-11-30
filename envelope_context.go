package secureauth

import (
	"encoding/json"
	"errors"
	"strings"
)

// EnvelopeRole distinguishes per-resource audiences from generic authorizations.
func EnvelopeRole(authorization string) string {
	if strings.HasSuffix(authorization, "-admin") {
		return "admin"
	}
	if strings.HasSuffix(authorization, "-member") {
		return "member"
	}
	return "authorization"
}

// ValidateKeyContext never accepts a signature over a bare wrapped key.
// The exact JSON bytes are signed; fields are independently compared to the
// authenticated request and database row before the signature is evaluated.
func ValidateKeyContext(value, host, authorization, recipient, role string, version int64, wrapped string) error {
	invalid := errors.New("invalid contextual key envelope")
	if len(value) == 0 || len(value) > 16384 || host == "" || authorization == "" || recipient == "" || version < 1 || version > 2147483647 || role != EnvelopeRole(authorization) {
		return invalid
	}
	var fields []json.RawMessage
	if json.Unmarshal([]byte(value), &fields) != nil || len(fields) != 7 {
		return invalid
	}
	expected := []string{"sealspace-key-v3", strings.ToLower(host), authorization, recipient, role}
	for i, want := range expected {
		var got string
		if json.Unmarshal(fields[i], &got) != nil || got != want {
			return invalid
		}
	}
	var gotVersion int64
	var gotWrapped string
	if json.Unmarshal(fields[5], &gotVersion) != nil || gotVersion != version || json.Unmarshal(fields[6], &gotWrapped) != nil || gotWrapped != wrapped {
		return invalid
	}
	return nil
}
