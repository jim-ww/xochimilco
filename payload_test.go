// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package xochimilco

import (
	"bytes"
	"testing"
)

func TestPayloadEncryptionDecryption(t *testing.T) {
	plaintextIn := []byte("Lorem ipsum dolor sit amet, consectetur adipiscing elit.")

	keyMaterial, ciphertext, err := EncryptPayload(plaintextIn)
	if err != nil {
		t.Fatal(err)
	}

	if len(keyMaterial) != keyMaterialSize {
		t.Fatalf("key material is of %d bytes", len(keyMaterial))
	}
	if bytes.Contains(ciphertext, plaintextIn) {
		t.Fatal("ciphertext contains the plaintext")
	}

	plaintextOut, err := DecryptPayload(keyMaterial, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plaintextIn, plaintextOut) {
		t.Fatalf("plaintext differs, %v %v", plaintextIn, plaintextOut)
	}
}

func TestPayloadEncryptionFreshKeys(t *testing.T) {
	plaintext := []byte("Lorem ipsum dolor sit amet, consectetur adipiscing elit.")

	keyMaterialA, ciphertextA, err := EncryptPayload(plaintext)
	if err != nil {
		t.Fatal(err)
	}

	keyMaterialB, ciphertextB, err := EncryptPayload(plaintext)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(keyMaterialA, keyMaterialB) || bytes.Equal(ciphertextA, ciphertextB) {
		t.Fatal("a payload key was reused")
	}
}

func TestPayloadDecryptionInvalid(t *testing.T) {
	plaintext := []byte("Lorem ipsum dolor sit amet, consectetur adipiscing elit.")

	keyMaterial, ciphertext, err := EncryptPayload(plaintext)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := DecryptPayload(keyMaterial[:keyMaterialSize-1], ciphertext); err == nil {
		t.Error("a truncated key material did not error")
	}

	brokenTag := append([]byte{}, keyMaterial...)
	brokenTag[len(brokenTag)-1] ^= 0xff
	if _, err := DecryptPayload(brokenTag, ciphertext); err == nil {
		t.Error("a modified authentication tag did not error")
	}

	brokenCipher := append([]byte{}, ciphertext...)
	brokenCipher[0] ^= 0xff
	if _, err := DecryptPayload(keyMaterial, brokenCipher); err == nil {
		t.Error("a modified ciphertext did not error")
	}

	if _, err := DecryptPayload(keyMaterial, ciphertext[:len(ciphertext)-1]); err == nil {
		t.Error("a truncated ciphertext did not error")
	}
}
