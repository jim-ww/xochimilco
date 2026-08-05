// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements legacy OMEMO's (pre-standardization, namespace
// eu.siacs.conversations.axolotl, "OMEMO 1") message encryption. Unlike
// EncryptPayload/DecryptPayload (OMEMO 2, XEP-0384), there is no separate
// HKDF-derived payload key layer and no XEP-0420 envelope: the plaintext is
// encrypted directly with a fresh AES-128-GCM key and a randomly generated
// IV. The IV is not confidential and is sent alongside the ciphertext in the
// clear (an explicit <iv/> element on the wire); only the 16-byte key
// concatenated with the GCM authentication tag travels through the Double
// Ratchet, per XEP-0384's now-superseded 0.3.0 revision: "The client MUST
// use fresh, randomly generated key/IV pairs with AES-128 in Galois/Counter
// Mode (GCM). The 16 bytes key and the GCM authentication tag ... are
// concatenated and ... encrypted using the corresponding long-standing
// SignalProtocol session."

package xochimilco

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
)

const (
	// payloadKeySizeV1 is the length of a legacy payload's random AES-128 key.
	payloadKeySizeV1 = 16

	// payloadIVSizeV1 is the length of a legacy payload's randomly generated
	// GCM nonce/IV, sent in the clear alongside the ciphertext.
	payloadIVSizeV1 = 12

	// payloadTagSizeV1 is the length of the GCM authentication tag.
	payloadTagSizeV1 = 16

	// keyMaterialSizeV1 is the length of the key material passed through the
	// Double Ratchet: the payload's key concatenated with its GCM tag.
	keyMaterialSizeV1 = payloadKeySizeV1 + payloadTagSizeV1
)

// EncryptPayloadV1 encrypts plaintext with a fresh AES-128-GCM key/IV pair,
// as legacy OMEMO (eu.siacs.conversations.axolotl) demands.
//
// The returned keyMaterial (key || GCM tag) is what must be sent through the
// Double Ratchet; iv is sent unencrypted in the wire's <iv/> element;
// ciphertext is the wire's <payload/> content, both base64 encoded by the
// caller.
func EncryptPayloadV1(plaintext []byte) (keyMaterial, iv, ciphertext []byte, err error) {
	key := make([]byte, payloadKeySizeV1)
	if _, err = rand.Read(key); err != nil {
		return
	}

	iv = make([]byte, payloadIVSizeV1)
	if _, err = rand.Read(iv); err != nil {
		return
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, payloadIVSizeV1)
	if err != nil {
		return
	}

	sealed := gcm.Seal(nil, iv, plaintext, nil)
	ciphertext = sealed[:len(sealed)-payloadTagSizeV1]
	tag := sealed[len(sealed)-payloadTagSizeV1:]

	keyMaterial = append(key, tag...)
	return
}

// DecryptPayloadV1 is the counterpart to EncryptPayloadV1: after a recipient
// device's own DoubleRatchet.Decrypt has recovered the key material and the
// wire has supplied iv and ciphertext, this recovers the plaintext.
func DecryptPayloadV1(keyMaterial, iv, ciphertext []byte) (plaintext []byte, err error) {
	if len(keyMaterial) != keyMaterialSizeV1 {
		return nil, fmt.Errorf("key material MUST be of %d bytes", keyMaterialSizeV1)
	}
	if len(iv) != payloadIVSizeV1 {
		return nil, fmt.Errorf("iv MUST be of %d bytes", payloadIVSizeV1)
	}

	key := keyMaterial[:payloadKeySizeV1]
	tag := keyMaterial[payloadKeySizeV1:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, payloadIVSizeV1)
	if err != nil {
		return
	}

	sealed := append(append([]byte{}, ciphertext...), tag...)
	return gcm.Open(nil, iv, sealed, nil)
}
