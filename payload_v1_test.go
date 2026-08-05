// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package xochimilco

import (
	"bytes"
	"testing"
)

func TestPayloadV1EncryptionDecryption(t *testing.T) {
	plaintextIn := []byte("Lorem ipsum dolor sit amet, consectetur adipiscing elit.")

	keyMaterial, iv, ciphertext, err := EncryptPayloadV1(plaintextIn)
	if err != nil {
		t.Fatal(err)
	}

	if len(keyMaterial) != keyMaterialSizeV1 {
		t.Fatalf("key material is of %d bytes", len(keyMaterial))
	}
	if len(iv) != payloadIVSizeV1 {
		t.Fatalf("iv is of %d bytes", len(iv))
	}
	if len(ciphertext) != len(plaintextIn) {
		t.Fatalf("ciphertext length %d differs from plaintext length %d (GCM must not pad)", len(ciphertext), len(plaintextIn))
	}
	if bytes.Contains(ciphertext, plaintextIn) {
		t.Fatal("ciphertext contains the plaintext")
	}

	plaintextOut, err := DecryptPayloadV1(keyMaterial, iv, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plaintextIn, plaintextOut) {
		t.Fatalf("plaintext differs, %v %v", plaintextIn, plaintextOut)
	}
}

func TestPayloadV1EncryptionFreshKeys(t *testing.T) {
	plaintext := []byte("Lorem ipsum dolor sit amet, consectetur adipiscing elit.")

	keyMaterialA, ivA, ciphertextA, err := EncryptPayloadV1(plaintext)
	if err != nil {
		t.Fatal(err)
	}

	keyMaterialB, ivB, ciphertextB, err := EncryptPayloadV1(plaintext)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(keyMaterialA, keyMaterialB) {
		t.Fatal("a payload key was reused")
	}
	if bytes.Equal(ivA, ivB) {
		t.Fatal("an iv was reused")
	}
	if bytes.Equal(ciphertextA, ciphertextB) {
		t.Fatal("ciphertext was reused")
	}
}

func TestPayloadV1DecryptionInvalid(t *testing.T) {
	plaintext := []byte("Lorem ipsum dolor sit amet, consectetur adipiscing elit.")

	keyMaterial, iv, ciphertext, err := EncryptPayloadV1(plaintext)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := DecryptPayloadV1(keyMaterial[:keyMaterialSizeV1-1], iv, ciphertext); err == nil {
		t.Error("a truncated key material did not error")
	}

	if _, err := DecryptPayloadV1(keyMaterial, iv[:payloadIVSizeV1-1], ciphertext); err == nil {
		t.Error("a truncated iv did not error")
	}

	brokenTag := append([]byte{}, keyMaterial...)
	brokenTag[len(brokenTag)-1] ^= 0xff
	if _, err := DecryptPayloadV1(brokenTag, iv, ciphertext); err == nil {
		t.Error("a modified authentication tag did not error")
	}

	brokenCipher := append([]byte{}, ciphertext...)
	if len(brokenCipher) > 0 {
		brokenCipher[0] ^= 0xff
	}
	if _, err := DecryptPayloadV1(keyMaterial, iv, brokenCipher); err == nil {
		t.Error("a modified ciphertext did not error")
	}

	brokenIv := append([]byte{}, iv...)
	brokenIv[0] ^= 0xff
	if _, err := DecryptPayloadV1(keyMaterial, brokenIv, ciphertext); err == nil {
		t.Error("a modified iv did not error")
	}
}

func TestPayloadV1EmptyPlaintext(t *testing.T) {
	keyMaterial, iv, ciphertext, err := EncryptPayloadV1(nil)
	if err != nil {
		t.Fatal(err)
	}

	plaintext, err := DecryptPayloadV1(keyMaterial, iv, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if len(plaintext) != 0 {
		t.Fatalf("expected empty plaintext, got %v", plaintext)
	}
}
