// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements OMEMO's message encryption resp. decryption, XEP-0384.
// The payload itself is encrypted with a fresh random key. Only this key and
// the payload's authentication tag - the key material - are passed through the
// Double Ratchet.

package xochimilco

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"

	"github.com/jim-ww/xochimilco/internal/pkcs7"
)

const (
	// payloadInfo is the HKDF info to derive a payload's key material.
	payloadInfo = "OMEMO Payload"

	// payloadKeySize is the length of a payload's random key.
	payloadKeySize = 32

	// payloadMacSize is the length of a payload's truncated authentication tag.
	payloadMacSize = 16

	// keyMaterialSize is the length of the key material passed through the
	// Double Ratchet, the payload's key concatenated with its tag.
	keyMaterialSize = payloadKeySize + payloadMacSize
)

// payloadParams derives the encryption key, authentication key and IV from a
// payload's key, as OMEMO demands; 80 bytes of an HKDF-SHA-256 keyed by the
// key, 256 zero-bits as the salt and "OMEMO Payload" as the info.
func payloadParams(key []byte) (encKey, authKey, iv []byte, err error) {
	if len(key) != payloadKeySize {
		err = fmt.Errorf("payload key MUST be of %d bytes", payloadKeySize)
		return
	}

	encKey = make([]byte, 32)
	authKey = make([]byte, 32)
	iv = make([]byte, aes.BlockSize)

	kdf := hkdf.New(sha256.New, key, bytes.Repeat([]byte{0x00}, sha256.Size), []byte(payloadInfo))
	for _, k := range []*[]byte{&encKey, &authKey, &iv} {
		if _, err = io.ReadFull(kdf, *k); err != nil {
			return
		}
	}

	return
}

// encryptPayload with a fresh random key, resulting in the ciphertext and the
// key material to be sent through the Double Ratchet.
//
// The key material is the concatenation of the 32 bytes key and the ciphertext's
// 16 bytes authentication tag.
func encryptPayload(plaintext []byte) (keyMaterial, ciphertext []byte, err error) {
	key := make([]byte, payloadKeySize)
	if _, err = rand.Read(key); err != nil {
		return
	}

	encKey, authKey, iv, err := payloadParams(key)
	if err != nil {
		return
	}

	padded, err := pkcs7.Pad(plaintext, aes.BlockSize)
	if err != nil {
		return
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return
	}

	ciphertext = make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	mac := hmac.New(sha256.New, authKey)
	if _, err = mac.Write(ciphertext); err != nil {
		return
	}

	keyMaterial = append(key, mac.Sum(nil)[:payloadMacSize]...)
	return
}

// decryptPayload based on the key material received through the Double Ratchet.
func decryptPayload(keyMaterial, ciphertext []byte) (plaintext []byte, err error) {
	if len(keyMaterial) != keyMaterialSize {
		return nil, fmt.Errorf("key material MUST be of %d bytes", keyMaterialSize)
	}

	encKey, authKey, iv, err := payloadParams(keyMaterial[:payloadKeySize])
	if err != nil {
		return
	}

	mac := hmac.New(sha256.New, authKey)
	if _, err = mac.Write(ciphertext); err != nil {
		return
	}
	if !hmac.Equal(keyMaterial[payloadKeySize:], mac.Sum(nil)[:payloadMacSize]) {
		return nil, fmt.Errorf("HMAC differs")
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return
	}

	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ciphertext is not aligned to block size")
	}

	padded := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(padded, ciphertext)

	return pkcs7.Unpad(padded, aes.BlockSize)
}
