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

func TestXEdDSASignVerify(t *testing.T) {
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()

	message := []byte("Lorem ipsum dolor sit amet")

	sig, err := XEdDSASign(priv.Bytes(), message)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 64 {
		t.Fatalf("signature is of %d bytes, want 64", len(sig))
	}

	if !XEdDSAVerify(pub, message, sig) {
		t.Fatal("valid signature did not verify")
	}
}

func TestXEdDSAVerifyRejectsTampering(t *testing.T) {
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()

	message := []byte("Lorem ipsum dolor sit amet")

	sig, err := XEdDSASign(priv.Bytes(), message)
	if err != nil {
		t.Fatal(err)
	}

	if XEdDSAVerify(pub, []byte("a different message"), sig) {
		t.Error("verify accepted a signature over a different message")
	}

	otherPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if XEdDSAVerify(otherPriv.PublicKey().Bytes(), message, sig) {
		t.Error("verify accepted a signature under the wrong public key")
	}

	brokenSig := append([]byte{}, sig...)
	brokenSig[0] ^= 0xff
	if XEdDSAVerify(pub, message, brokenSig) {
		t.Error("verify accepted a tampered signature")
	}
}

func TestXEdDSASignFreshNonce(t *testing.T) {
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	message := []byte("Lorem ipsum dolor sit amet")

	sigA, err := XEdDSASign(priv.Bytes(), message)
	if err != nil {
		t.Fatal(err)
	}
	sigB, err := XEdDSASign(priv.Bytes(), message)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(sigA, sigB) {
		t.Fatal("two signatures over the same message were identical (nonce reused)")
	}
}

// TestXEdDSASignVerifyBothSignBits runs sign+verify over many random
// identity keys specifically to exercise both possible values of the
// derived Edwards public point's natural sign bit - unlike a single fixed
// key, this would have caught the earlier bug where the sign-bit handling
// only agreed between sign and verify for the ~50% of keys whose natural
// sign bit happened to be 0, and silently produced signatures no real
// client would accept for the other ~50%.
func TestXEdDSASignVerifyBothSignBits(t *testing.T) {
	curve := ecdh.X25519()
	message := []byte("Lorem ipsum dolor sit amet")

	var sawSignBit0, sawSignBit1 bool
	for i := 0; i < 200 && !(sawSignBit0 && sawSignBit1); i++ {
		priv, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub := priv.PublicKey().Bytes()

		sig, err := XEdDSASign(priv.Bytes(), message)
		if err != nil {
			t.Fatal(err)
		}
		if !XEdDSAVerify(pub, message, sig) {
			t.Fatalf("valid signature did not verify (iteration %d, priv=%x)", i, priv.Bytes())
		}

		if sig[63]&0x80 != 0 {
			sawSignBit1 = true
		} else {
			sawSignBit0 = true
		}
	}
	if !sawSignBit0 || !sawSignBit1 {
		t.Fatalf("didn't observe both sign-bit cases in 200 tries (0=%v 1=%v) - test is not exercising both branches", sawSignBit0, sawSignBit1)
	}
}
