// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements the key derivation functions this wire protocol
// demands - verified against github.com/janimo/textsecure/axolotl/ratchet.go.
// The chain/message key derivation (chainKdf) is byte-for-byte identical to
// OMEMO 2's (xochimilco/doubleratchet's chainKdf): HMAC-SHA-256 keyed by the
// chain key, with constants 0x01 for the message key and 0x02 for the next
// chain key. Everything downstream of that - the HKDF domain-separation
// strings and the message-key-to-cipher/mac/iv split - differs and is
// deliberately not shared with doubleratchet's implementation.

package legacysignal

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

const (
	// x3dhInfo is the HKDF info splitting X3DH's raw DH-chain output into
	// the session's initial root key and (for the passive party) sending
	// chain key - libsignal's "WhisperText".
	x3dhInfo = "WhisperText"

	// ratchetInfo is the HKDF info for every Diffie-Hellman ratchet step
	// after session establishment (and the active party's own initial
	// step) - libsignal's "WhisperRatchet".
	ratchetInfo = "WhisperRatchet"

	// messageKeysInfo is the HKDF info deriving a message's cipher key,
	// MAC key and IV from a chain's message key material - libsignal's
	// "WhisperMessageKeys".
	messageKeysInfo = "WhisperMessageKeys"
)

// deriveSecrets is a thin HKDF-SHA-256 wrapper, matching DeriveSecrets in
// the reference implementation.
func deriveSecrets(ikm, salt []byte, info string, size int) ([]byte, error) {
	return hkdf.Key(sha256.New, ikm, salt, info, size)
}

// deriveRootAndChain splits X3DH's raw DH-chain output into a (rootKey,
// chainKey) pair via x3dhInfo - X3DH's calculateDerivedKeys.
func deriveRootAndChain(dhChainOutput []byte) (rootKey, chainKey []byte, err error) {
	b, err := deriveSecrets(dhChainOutput, nil, x3dhInfo, 64)
	if err != nil {
		return nil, nil, err
	}
	return b[:32], b[32:], nil
}

// ratchetStep derives the next (rootKey, chainKey) pair from a DH ratchet
// step's output, keyed by the previous root key - the reference's
// rootKey.createChain / KDF_RK.
func ratchetStep(rootKeyIn, dhOutput []byte) (rootKeyOut, chainKey []byte, err error) {
	if len(rootKeyIn) != 32 {
		return nil, nil, fmt.Errorf("root key MUST be of 32 bytes")
	}
	b, err := deriveSecrets(dhOutput, rootKeyIn, ratchetInfo, 64)
	if err != nil {
		return nil, nil, err
	}
	return b[:32], b[32:], nil
}

// chainStep advances a chain key by one message, returning the next chain
// key and this message's key material - identical construction to
// doubleratchet's chainKdf (HMAC-SHA-256 with 0x01/0x02 constants), shared
// across both OMEMO wire protocols.
func chainStep(chainKeyIn []byte) (chainKeyOut, msgKeyMaterial []byte, err error) {
	if len(chainKeyIn) != 32 {
		return nil, nil, fmt.Errorf("chain key MUST be of 32 bytes")
	}
	for _, step := range []struct {
		constant byte
		out      *[]byte
	}{{0x01, &msgKeyMaterial}, {0x02, &chainKeyOut}} {
		m := hmac.New(sha256.New, chainKeyIn)
		m.Write([]byte{step.constant})
		*step.out = m.Sum(nil)
	}
	return
}

// messageKeys is the per-message cipher key, MAC key and IV derived from a
// chain's message key material.
type messageKeys struct {
	cipherKey []byte
	macKey    []byte
	iv        []byte
}

// deriveMessageKeys splits msgKeyMaterial (chainStep's output) into cipher
// key (32), MAC key (32) and IV (16) via messageKeysInfo.
func deriveMessageKeys(msgKeyMaterial []byte) (messageKeys, error) {
	b, err := deriveSecrets(msgKeyMaterial, nil, messageKeysInfo, 80)
	if err != nil {
		return messageKeys{}, err
	}
	return messageKeys{cipherKey: b[:32], macKey: b[32:64], iv: b[64:80]}, nil
}
