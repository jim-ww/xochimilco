// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements the version byte, framing and MAC that wrap the
// protobuf messages in protobuf.go into the actual bytes carried in a
// legacy OMEMO <key/> element - verified against
// github.com/janimo/textsecure/axolotl/messages.go.

package legacysignal

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

const (
	// currentVersion is the wire protocol version this package speaks - the
	// high nibble of the leading version byte. libsignal's wire protocol has
	// been at version 3 ("TextSecure v3") since long before OMEMO forked
	// from it, and every real legacy OMEMO client still speaks it.
	currentVersion = 3

	// macSize is the length of a WhisperMessage's truncated MAC. Unlike
	// OMEMO 2's 16-byte MAC, this wire protocol truncates to 8 bytes.
	macSize = 8
)

func makeVersionByte() byte {
	return (currentVersion << 4) | currentVersion
}

func versionFromByte(b byte) byte {
	return (b & 0xf0) >> 4
}

// mac computes the truncated HMAC-SHA-256 over the sender's and receiver's
// serialized (33-byte) identity keys followed by data (the version byte
// prefixed protobuf bytes), as this wire protocol demands - not just over
// the message bytes alone the way OMEMO 2's AD-based scheme does.
func mac(macKey, senderIdentity, receiverIdentity, data []byte) []byte {
	m := hmac.New(sha256.New, macKey)
	m.Write(senderIdentity)
	m.Write(receiverIdentity)
	m.Write(data)
	return m.Sum(nil)[:macSize]
}

// encodeWhisperMessage serializes msg, appending the version byte and MAC -
// the full bytes a <key/> (non-prekey) element carries.
func encodeWhisperMessage(msg whisperMessage, macKey, senderIdentity, receiverIdentity []byte) []byte {
	data := append([]byte{makeVersionByte()}, msg.marshal()...)
	tag := mac(macKey, senderIdentity, receiverIdentity, data)
	return append(data, tag...)
}

// decodeWhisperMessage parses and MAC-verifies serialized, the counterpart
// to encodeWhisperMessage.
func decodeWhisperMessage(serialized, macKey, senderIdentity, receiverIdentity []byte) (whisperMessage, error) {
	if len(serialized) <= 1+macSize {
		return whisperMessage{}, fmt.Errorf("serialized WhisperMessage too short")
	}
	if versionFromByte(serialized[0]) != currentVersion {
		return whisperMessage{}, fmt.Errorf("unsupported WhisperMessage version %d", versionFromByte(serialized[0]))
	}

	data := serialized[:len(serialized)-macSize]
	theirMAC := serialized[len(serialized)-macSize:]
	ourMAC := mac(macKey, senderIdentity, receiverIdentity, data)
	if !hmac.Equal(ourMAC, theirMAC) {
		return whisperMessage{}, fmt.Errorf("MAC differs")
	}

	msg, err := parseWhisperMessage(data[1:])
	if err != nil {
		return whisperMessage{}, err
	}
	return msg, nil
}

// encodePreKeyWhisperMessage serializes msg with its own leading version
// byte - the full bytes a <key prekey="true"/> element carries. Unlike
// WhisperMessage, there's no MAC on this outer layer; msg.message is
// already a fully MAC'd, encoded WhisperMessage in its own right.
func encodePreKeyWhisperMessage(msg preKeyWhisperMessage) []byte {
	return append([]byte{makeVersionByte()}, msg.marshal()...)
}

// decodePreKeyWhisperMessage parses serialized, the counterpart to
// encodePreKeyWhisperMessage.
func decodePreKeyWhisperMessage(serialized []byte) (preKeyWhisperMessage, error) {
	if len(serialized) < 1 {
		return preKeyWhisperMessage{}, fmt.Errorf("serialized PreKeyWhisperMessage too short")
	}
	if versionFromByte(serialized[0]) != currentVersion {
		return preKeyWhisperMessage{}, fmt.Errorf("unsupported PreKeyWhisperMessage version %d", versionFromByte(serialized[0]))
	}
	return parsePreKeyWhisperMessage(serialized[1:])
}
