// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package doubleratchet

import (
	"bytes"
	"testing"
)

func TestOmemoMessageMarshal(t *testing.T) {
	msg := omemoMessage{
		msgNo:      1,
		prevNo:     300,
		dhPub:      bytes.Repeat([]byte{0xaa}, 32),
		ciphertext: []byte{0x17, 0x23},
	}

	// 0x08 0x01                | field 1, varint 1
	// 0x10 0xac 0x02           | field 2, varint 300
	// 0x1a 0x20 0xaa..0xaa     | field 3, 32 bytes
	// 0x22 0x02 0x17 0x23      | field 4, 2 bytes
	expected := []byte{0x08, 0x01, 0x10, 0xac, 0x02, 0x1a, 0x20}
	expected = append(expected, msg.dhPub...)
	expected = append(expected, 0x22, 0x02, 0x17, 0x23)

	data, err := msg.marshal(true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, expected) {
		t.Fatalf("unexpected encoding, %x %x", data, expected)
	}

	// The Double Ratchet's CONCAT uses the header without the ciphertext.
	header, err := msg.marshal(false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(header, expected[:len(expected)-4]) {
		t.Fatalf("unexpected header encoding, %x", header)
	}

	msgOut, err := parseOmemoMessage(data)
	if err != nil {
		t.Fatal(err)
	}
	if msgOut.msgNo != msg.msgNo || msgOut.prevNo != msg.prevNo {
		t.Errorf("message numbers differ, %v", msgOut)
	}
	if !bytes.Equal(msgOut.dhPub, msg.dhPub) || !bytes.Equal(msgOut.ciphertext, msg.ciphertext) {
		t.Errorf("fields differ, %v", msgOut)
	}
}

func TestOmemoMessageParseUnknownField(t *testing.T) {
	msg := omemoMessage{
		msgNo:      23,
		prevNo:     42,
		dhPub:      bytes.Repeat([]byte{0xbb}, 32),
		ciphertext: []byte{0x17},
	}

	data, err := msg.marshal(true)
	if err != nil {
		t.Fatal(err)
	}

	// Unknown fields MUST be ignored; field 5, varint 1.
	data = append(data, 0x28, 0x01)

	if _, err := parseOmemoMessage(data); err != nil {
		t.Fatal(err)
	}
}

func TestOmemoMessageParseInvalid(t *testing.T) {
	completeMsg := omemoMessage{
		msgNo:  1,
		prevNo: 2,
		dhPub:  bytes.Repeat([]byte{0xcc}, 32),
	}
	complete, err := completeMsg.marshal(false)
	if err != nil {
		t.Fatal(err)
	}

	inputs := [][]byte{
		// no fields at all
		{},
		// only the message number
		{0x08, 0x01},
		// a truncated varint
		{0x08, 0x80},
		// a truncated length delimited field
		{0x1a, 0x20, 0xff},
		// an unsupported wire type, field 1 with wire type 3
		{0x0b},
		// a DH public key of an invalid length
		{0x08, 0x01, 0x10, 0x02, 0x1a, 0x01, 0xff},
		// trailing garbage
		append(append([]byte{}, complete...), 0xff),
	}

	for _, input := range inputs {
		if _, err := parseOmemoMessage(input); err == nil {
			t.Errorf("%x did not error", input)
		}
	}
}

func TestOmemoAuthenticatedMessage(t *testing.T) {
	msg := omemoAuthenticatedMessage{
		mac:     bytes.Repeat([]byte{0xdd}, macSize),
		message: []byte{0x08, 0x01},
	}

	data, err := msg.marshal()
	if err != nil {
		t.Fatal(err)
	}

	msgOut, err := parseOmemoAuthenticatedMessage(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msgOut.mac, msg.mac) || !bytes.Equal(msgOut.message, msg.message) {
		t.Fatalf("fields differ, %v", msgOut)
	}

	// OMEMO demands authentication tags of exactly 16 bytes.
	shortMac := omemoAuthenticatedMessage{
		mac:     bytes.Repeat([]byte{0xdd}, macSize-1),
		message: []byte{0x08, 0x01},
	}
	if _, err := shortMac.marshal(); err == nil {
		t.Error("a short authentication tag did not error")
	}

	inputs := [][]byte{
		// no fields at all
		{},
		// only the mac
		append([]byte{0x0a, byte(macSize)}, msg.mac...),
		// a mac of an invalid length
		{0x0a, 0x01, 0xff, 0x12, 0x02, 0x08, 0x01},
	}

	for _, input := range inputs {
		if _, err := parseOmemoAuthenticatedMessage(input); err == nil {
			t.Errorf("%x did not error", input)
		}
	}
}
