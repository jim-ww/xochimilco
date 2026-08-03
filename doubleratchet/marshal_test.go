// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package doubleratchet

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding"
	"testing"
)

var (
	_ encoding.BinaryMarshaler   = (*DoubleRatchet)(nil)
	_ encoding.BinaryUnmarshaler = (*DoubleRatchet)(nil)
)

func newX25519Pair(t *testing.T) (pub, priv []byte) {
	t.Helper()

	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes(), k.Bytes()
}

func roundTrip(t *testing.T, dr *DoubleRatchet) *DoubleRatchet {
	t.Helper()

	data, err := dr.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	out := &DoubleRatchet{}
	if err := out.UnmarshalBinary(data); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	return out
}

// TestMarshalRoundTrip re-serializes both parties after every step of a short
// conversation and checks the restored ratchet can still exchange messages,
// including the case where marshaling happens before either chain has been
// used (chainKeySend/chainKeyRecv still nil).
func TestMarshalRoundTrip(t *testing.T) {
	sessKey := bytes.Repeat([]byte{0x42}, 32)
	associatedData := []byte("alice||bob")
	spkPub, spkPriv := newX25519Pair(t)

	alice, err := CreateActive(append([]byte{}, sessKey...), associatedData, spkPub)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := CreatePassive(append([]byte{}, sessKey...), associatedData, spkPub, spkPriv)
	if err != nil {
		t.Fatal(err)
	}

	// Round trip immediately, before any ratchet step has occurred.
	alice = roundTrip(t, alice)
	bob = roundTrip(t, bob)

	msg1, err := alice.Encrypt([]byte("hello bob"))
	if err != nil {
		t.Fatal(err)
	}
	alice = roundTrip(t, alice)

	plaintext, err := bob.Decrypt(msg1)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "hello bob" {
		t.Fatalf("got %q", plaintext)
	}
	bob = roundTrip(t, bob)

	msg2, err := bob.Encrypt([]byte("hi alice"))
	if err != nil {
		t.Fatal(err)
	}
	bob = roundTrip(t, bob)

	plaintext, err = alice.Decrypt(msg2)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "hi alice" {
		t.Fatalf("got %q", plaintext)
	}

	// Exercise the skipped-message-key buffer surviving a round trip.
	msg3, err := bob.Encrypt([]byte("skip me"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = bob.Encrypt([]byte("out of order"))
	if err != nil {
		t.Fatal(err)
	}
	msg4, err := bob.Encrypt([]byte("also out of order"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := alice.Decrypt(msg4); err != nil {
		t.Fatal(err)
	}
	alice = roundTrip(t, alice)
	if plaintext, err = alice.Decrypt(msg3); err != nil {
		t.Fatal(err)
	} else if string(plaintext) != "skip me" {
		t.Fatalf("got %q", plaintext)
	}
}
