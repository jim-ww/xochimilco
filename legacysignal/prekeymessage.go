// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package legacysignal

import "fmt"

// PreKeyMessage is a parsed PreKeyWhisperMessage: everything a responding
// party needs to look up its own referenced prekey records and complete
// the session, plus the embedded WhisperMessage bytes to decrypt via
// Session.DecryptWhisperMessage once the session exists.
type PreKeyMessage struct {
	IdentityKey    []byte // raw 32-byte sender identity key
	BaseKey        []byte // raw 32-byte X3DH ephemeral key
	Message        []byte // embedded, still-encoded WhisperMessage
	PreKeyID       uint32
	SignedPreKeyID uint32
	RegistrationID uint32
}

// ParsePreKeyMessage parses a <key prekey="true"/> element's wire bytes.
// The caller is expected to look up its local signed/one-time prekey
// records by SignedPreKeyID/PreKeyID, then call ReceiveInitialMessage and
// NewPassiveSession with IdentityKey/BaseKey to construct the Session, and
// finally Session.DecryptWhisperMessage(Message) to recover the plaintext.
func ParsePreKeyMessage(data []byte) (*PreKeyMessage, error) {
	pkwm, err := decodePreKeyWhisperMessage(data)
	if err != nil {
		return nil, fmt.Errorf("decoding PreKeyWhisperMessage: %w", err)
	}
	identityKey, err := parseKey(pkwm.identityKey)
	if err != nil {
		return nil, fmt.Errorf("parsing identityKey: %w", err)
	}
	baseKey, err := parseKey(pkwm.baseKey)
	if err != nil {
		return nil, fmt.Errorf("parsing baseKey: %w", err)
	}
	return &PreKeyMessage{
		IdentityKey:    identityKey,
		BaseKey:        baseKey,
		Message:        pkwm.message,
		PreKeyID:       pkwm.preKeyID,
		SignedPreKeyID: pkwm.signedPreKeyID,
		RegistrationID: pkwm.registrationID,
	}, nil
}
