// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package x3dh

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func TestX3dh(t *testing.T) {
	aliceIdPub, aliceIdPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	bobIdPub, bobIdPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	// Bob creates and publishes a SPK and an OPK.
	spkPub, spkPriv, spkSig, err := CreateNewSpk(bobIdPriv)
	if err != nil {
		t.Fatal(err)
	}

	opkPub, opkPriv, err := CreateNewOpk()
	if err != nil {
		t.Fatal(err)
	}

	// Alice fetches (bobIdPub, spkPub, spkSig, opkPub) from Bob / a key server.
	aliceSk, aliceAd, ekPub, err := CreateInitialMessage(aliceIdPriv, bobIdPub, spkPub, spkSig, opkPub)
	if err != nil {
		t.Fatal(err)
	}

	// Alice contacts Bob with (aliceIdPub, ekPub) and some AEAD ciphertext.
	bobSk, bobAd, err := ReceiveInitialMessage(bobIdPriv, aliceIdPub, spkPriv, opkPriv, ekPub)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(aliceSk, bobSk) {
		t.Errorf("secret keys differ, %x %x", aliceSk, bobSk)
	}
	if !bytes.Equal(aliceAd, bobAd) {
		t.Errorf("associated data differ, %x %x", aliceAd, bobAd)
	}

	// OMEMO demands the associated data to be Encode(IK_A) || Encode(IK_B),
	// starting with the initiating party's identity key.
	expectedAd := append([]byte(aliceIdPub), []byte(bobIdPub)...)
	if !bytes.Equal(aliceAd, expectedAd) {
		t.Errorf("associated data is not Encode(IK_A) || Encode(IK_B), %x %x", aliceAd, expectedAd)
	}
}

// TestX3dhRequiresOpk as OMEMO rejects key agreements without a one-time
// prekey.
func TestX3dhRequiresOpk(t *testing.T) {
	aliceIdPub, aliceIdPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	bobIdPub, bobIdPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	spkPub, spkPriv, spkSig, err := CreateNewSpk(bobIdPriv)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := CreateInitialMessage(aliceIdPriv, bobIdPub, spkPub, spkSig, nil); err == nil {
		t.Error("creating an initial message without an OPK did not error")
	}

	ekPub, _, err := CreateNewOpk()
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := ReceiveInitialMessage(bobIdPriv, aliceIdPub, spkPriv, nil, ekPub); err == nil {
		t.Error("receiving an initial message without an OPK did not error")
	}
}
