// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package doubleratchet

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestKeyBufferFind(t *testing.T) {
	dhKeys := make([][]byte, 4)
	for i := 0; i < len(dhKeys); i++ {
		dhKeys[i] = make([]byte, 32)
		if _, err := rand.Read(dhKeys[i]); err != nil {
			t.Fatal(err)
		}
	}

	kb := newKeyBuffer()

	if _, err := kb.find([]byte{0xFF}, 0); err == nil {
		t.Fatal("found non existing dh key")
	}
	if _, err := kb.find(dhKeys[0], 1); err == nil {
		t.Fatal("found non existing message key")
	}

	for i, dhKey := range dhKeys {
		kb.insert(dhKey, 0, []byte{byte(i)})
	}

	if _, err := kb.find([]byte{0xFF}, 0); err == nil {
		t.Fatal("found non existing dh key")
	}
	if _, err := kb.find(dhKeys[0], 1); err == nil {
		t.Fatal("found non existing message key")
	}

	for i, dhKey := range dhKeys {
		if msgKey, err := kb.find(dhKey, 0); err != nil {
			t.Fatal(err)
		} else if !bytes.Equal(msgKey, []byte{byte(i)}) {
			t.Fatal("keys differ")
		}
	}
}

// TestKeyBufferFifo checks the FIFO eviction once the buffer is filled up, as
// OMEMO demands.
func TestKeyBufferFifo(t *testing.T) {
	dhKey := make([]byte, 32)
	if _, err := rand.Read(dhKey); err != nil {
		t.Fatal(err)
	}

	kb := newKeyBuffer()
	for i := 0; i < maxSkipKeys+10; i++ {
		kb.insert(dhKey, uint32(i), []byte{byte(i)})
	}

	if len(kb.keys) != maxSkipKeys {
		t.Fatalf("buffer holds %d keys", len(kb.keys))
	}

	for i := 0; i < 10; i++ {
		if _, err := kb.find(dhKey, uint32(i)); err == nil {
			t.Errorf("message key %d should have been discarded", i)
		}
	}

	for i := 10; i < maxSkipKeys+10; i++ {
		if _, err := kb.find(dhKey, uint32(i)); err != nil {
			t.Errorf("message key %d is missing: %v", i, err)
		}
	}
}
