// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package x3dh

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func newCurveKeyPair(t *testing.T) (pub, priv []byte) {
	t.Helper()
	p, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return p.PublicKey().Bytes(), p.Bytes()
}

func TestX3dhLegacy(t *testing.T) {
	aliceIdPub, aliceIdPriv := newCurveKeyPair(t)
	bobIdPub, bobIdPriv := newCurveKeyPair(t)

	spkPub, spkPriv, spkSig, err := CreateNewSpkLegacy(bobIdPriv)
	if err != nil {
		t.Fatal(err)
	}

	opkPub, opkPriv, err := CreateNewOpk()
	if err != nil {
		t.Fatal(err)
	}

	aliceSk, aliceAd, ekPub, err := CreateInitialMessageLegacy(aliceIdPriv, bobIdPub, spkPub, spkSig, opkPub)
	if err != nil {
		t.Fatal(err)
	}

	bobSk, bobAd, err := ReceiveInitialMessageLegacy(bobIdPriv, aliceIdPub, spkPriv, opkPriv, ekPub)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(aliceSk, bobSk) {
		t.Errorf("secret keys differ, %x %x", aliceSk, bobSk)
	}
	if !bytes.Equal(aliceAd, bobAd) {
		t.Errorf("associated data differ, %x %x", aliceAd, bobAd)
	}

	expectedAd := append([]byte(aliceIdPub), []byte(bobIdPub)...)
	if !bytes.Equal(aliceAd, expectedAd) {
		t.Errorf("associated data is not Encode(IK_A) || Encode(IK_B), %x %x", aliceAd, expectedAd)
	}
}

func TestX3dhLegacyRequiresOpk(t *testing.T) {
	aliceIdPub, aliceIdPriv := newCurveKeyPair(t)
	_, bobIdPriv := newCurveKeyPair(t)

	spkPub, spkPriv, spkSig, err := CreateNewSpkLegacy(bobIdPriv)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := CreateInitialMessageLegacy(aliceIdPriv, aliceIdPub, spkPub, spkSig, nil); err == nil {
		t.Error("creating an initial message without an OPK did not error")
	}

	ekPub, _, err := CreateNewOpk()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReceiveInitialMessageLegacy(bobIdPriv, aliceIdPub, spkPriv, nil, ekPub); err == nil {
		t.Error("receiving an initial message without an OPK did not error")
	}
}

func TestX3dhLegacyRejectsBadSpkSignature(t *testing.T) {
	_, aliceIdPriv := newCurveKeyPair(t)
	bobIdPub, bobIdPriv := newCurveKeyPair(t)

	spkPub, _, spkSig, err := CreateNewSpkLegacy(bobIdPriv)
	if err != nil {
		t.Fatal(err)
	}
	opkPub, _, err := CreateNewOpk()
	if err != nil {
		t.Fatal(err)
	}

	tamperedSpkPub := append([]byte{}, spkPub...)
	tamperedSpkPub[0] ^= 0xff

	if _, _, _, err := CreateInitialMessageLegacy(aliceIdPriv, bobIdPub, tamperedSpkPub, spkSig, opkPub); err == nil {
		t.Error("accepted a signed prekey that doesn't match its signature")
	}
}

// TestX3dhLegacyIdentityKeyIsNativeCurve25519 checks that no Ed25519 wire
// form is involved: a plain X25519 keypair round-trips through
// CreateNewSpkLegacy/CreateInitialMessageLegacy/ReceiveInitialMessageLegacy
// with no birational conversion needed by the caller.
func TestX3dhLegacyIdentityKeyIsNativeCurve25519(t *testing.T) {
	aliceIdPub, aliceIdPriv := newCurveKeyPair(t)
	bobIdPub, bobIdPriv := newCurveKeyPair(t)

	if len(aliceIdPub) != 32 || len(bobIdPub) != 32 {
		t.Fatalf("identity keys must be 32-byte Curve25519 points")
	}

	spkPub, spkPriv, spkSig, err := CreateNewSpkLegacy(bobIdPriv)
	if err != nil {
		t.Fatal(err)
	}
	opkPub, opkPriv, err := CreateNewOpk()
	if err != nil {
		t.Fatal(err)
	}

	_, _, ekPub, err := CreateInitialMessageLegacy(aliceIdPriv, bobIdPub, spkPub, spkSig, opkPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReceiveInitialMessageLegacy(bobIdPriv, aliceIdPub, spkPriv, opkPriv, ekPub); err != nil {
		t.Fatal(err)
	}
}
