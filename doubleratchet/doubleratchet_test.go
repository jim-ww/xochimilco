// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package doubleratchet

import (
	"bytes"
	"crypto/rand"
	norand "math/rand"
	"testing"
)

func testDoubleRatchetSetup(t *testing.T) (alice, bob *DoubleRatchet) {
	sessKey := make([]byte, 32)
	if _, err := rand.Read(sessKey); err != nil {
		t.Fatal(err)
	}

	associatedData := []byte("AD")

	bobPub, bobPriv, err := dhKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	alice, err = CreateActive(sessKey, associatedData, bobPub)
	if err != nil {
		t.Fatal(err)
	}

	bob, err = CreatePassive(sessKey, associatedData, bobPub, bobPriv)
	if err != nil {
		t.Fatal(err)
	}

	return
}

func TestDoubleRatchetPingPong(t *testing.T) {
	alice, bob := testDoubleRatchetSetup(t)
	actions := []struct {
		sender   *DoubleRatchet
		receiver *DoubleRatchet
		msgs     int
	}{
		{alice, bob, 1},
		{bob, alice, 1},
		{alice, bob, 2},
		{bob, alice, 3},
		{alice, bob, 5},
		{bob, alice, 8},
		{alice, bob, 13},
		{bob, alice, 21},
	}

	for _, action := range actions {
		for i := 0; i < action.msgs; i++ {
			msgIn := make([]byte, 16)
			if _, err := rand.Read(msgIn); err != nil {
				t.Fatal(err)
			}

			ciphertext, err := action.sender.Encrypt(msgIn)
			if err != nil {
				t.Fatal(err)
			}

			msgOut, err := action.receiver.Decrypt(ciphertext)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(msgIn, msgOut) {
				t.Fatalf("plaintext differ, %x %x", msgIn, msgOut)
			}
		}
	}
}

func TestDoubleRatchetLoss(t *testing.T) {
	alice, bob := testDoubleRatchetSetup(t)
	actions := []struct {
		sender   *DoubleRatchet
		receiver *DoubleRatchet
		msgs     int
		losses   int
	}{
		{alice, bob, 1, 0},
		{bob, alice, 1, 1},
		{alice, bob, 2, 1},
		{bob, alice, 3, 2},
		{alice, bob, 5, 3},
		{bob, alice, 7, 5},
	}

	for _, action := range actions {
		for i := 0; i < action.msgs; i++ {
			msgIn := make([]byte, 16)
			if _, err := rand.Read(msgIn); err != nil {
				t.Fatal(err)
			}

			ciphertext, err := action.sender.Encrypt(msgIn)
			if err != nil {
				t.Fatal(err)
			}

			if i < action.losses {
				continue
			}

			msgOut, err := action.receiver.Decrypt(ciphertext)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(msgIn, msgOut) {
				t.Fatalf("plaintext differ, %x %x", msgIn, msgOut)
			}
		}
	}
}

// TestDoubleRatchetMaxSkip checks OMEMO's limit of message keys to be skipped
// by a single message.
func TestDoubleRatchetMaxSkip(t *testing.T) {
	alice, bob := testDoubleRatchetSetup(t)

	// Synchronize both ratchets.
	ciphertext, err := alice.Encrypt([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Decrypt(ciphertext); err != nil {
		t.Fatal(err)
	}

	// Alice's messages are all lost but the last one.
	for i := 0; i < maxSkip+2; i++ {
		ciphertext, err = alice.Encrypt([]byte("lost"))
		if err != nil {
			t.Fatal(err)
		}
	}

	if _, err := bob.Decrypt(ciphertext); err == nil {
		t.Fatalf("skipping more than %d message keys did not error", maxSkip)
	}
}

func TestDoubleRatchetOutOfOrder(t *testing.T) {
	alice, bob := testDoubleRatchetSetup(t)
	actions := []struct {
		sender   *DoubleRatchet
		receiver *DoubleRatchet
		msgs     int
	}{
		{alice, bob, 2},
		{bob, alice, 3},
		{alice, bob, 5},
		{bob, alice, 7},
		{alice, bob, 11},
		{bob, alice, 19},
		{alice, bob, 23},
		{bob, alice, 29},
	}

	for _, action := range actions {
		var err error
		ciphertexts := make([][]byte, action.msgs)

		for i := 0; i < action.msgs; i++ {
			msgIn := make([]byte, 16)
			if _, err := rand.Read(msgIn); err != nil {
				t.Fatal(err)
			}

			ciphertexts[i], err = action.sender.Encrypt(msgIn)
			if err != nil {
				t.Fatal(err)
			}
		}

		norand.Shuffle(len(ciphertexts), func(i, j int) {
			ciphertexts[i], ciphertexts[j] = ciphertexts[j], ciphertexts[i]
		})

		for _, ciphertext := range ciphertexts {
			_, err = action.receiver.Decrypt(ciphertext)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestDoubleRatchetLateMessage checks a message arriving after its sender's
// next ratchet step is still decrypted, once, and a forged one in its place
// doesn't use up its key.
func TestDoubleRatchetLateMessage(t *testing.T) {
	alice, bob := testDoubleRatchetSetup(t)
	send := func(from *DoubleRatchet, text string) []byte {
		t.Helper()
		ciphertext, err := from.Encrypt([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return ciphertext
	}
	receive := func(to *DoubleRatchet, ciphertext []byte, want string) {
		t.Helper()
		if got, err := to.Decrypt(ciphertext); err != nil || string(got) != want {
			t.Fatalf("decrypted %q, %v, want %q", got, err, want)
		}
	}

	receive(bob, send(alice, "a0"), "a0")
	late, last := send(alice, "a1"), send(alice, "a2")
	receive(alice, send(bob, "b0"), "b0")
	receive(bob, send(alice, "a3"), "a3")

	forged := bytes.Clone(late)
	forged[len(forged)-1] ^= 1
	if _, err := bob.Decrypt(forged); err == nil {
		t.Fatal("forged message decrypted")
	}
	receive(bob, last, "a2")
	receive(bob, late, "a1")
	if _, err := bob.Decrypt(late); err == nil {
		t.Fatal("replayed message decrypted")
	}
	if n := len(bob.msgKeyBuffer.keys); n != 0 {
		t.Errorf("%d keys kept after use", n)
	}

	receive(alice, send(bob, "b1"), "b1")
	receive(bob, send(alice, "a4"), "a4")
}
