// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements XEdDSA to sign with and verify against Curve25519
// keys directly - no Ed25519 conversion of the identity key is involved,
// unlike x3dh.go's OMEMO 2 path. Legacy OMEMO (eu.siacs.conversations.
// axolotl) signs its bundle's signed prekey with the Curve25519 IdentityKey
// via this scheme.
//
// This does NOT implement the algorithm as described on
// https://signal.org/docs/specifications/xeddsa/ (which negates the
// private scalar so the derived Edwards point's sign bit is always 0, and
// carries no extra sign information in the signature). That description is
// a later formalization that doesn't match what real legacy OMEMO clients
// actually verify against - deployed clients descend from libsignal's
// original "curve25519sign" scheme, which never negates the scalar and
// instead steals the otherwise-always-zero top bit of the signature's s
// value to carry the public point's natural sign bit. The two schemes
// only agree for the ~50% of identity keys whose natural sign bit happens
// to be 0; for the rest they produce signatures no real client accepts.
//
// Verified against github.com/janimo/textsecure/curve25519sign, a real
// working Go port of that original scheme (in turn implementing the
// construction from https://moderncrypto.org/mail-archive/curves/2014/000205.html),
// rather than reconstructed from the newer spec text.
package x3dh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"math/big"

	"filippo.io/edwards25519"
)

// xeddsaNonceHashPrefix is the nonce hash's domain-separation prefix:
// 2^256 - 1 - 1 as a 32-byte little-endian integer, i.e. 0xFE followed by
// 31 bytes of 0xFF.
var xeddsaNonceHashPrefix = append([]byte{0xfe}, bytesRepeat(0xff, 31)...)

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// XEdDSASign signs message with the Curve25519 private key priv (a clamped
// 32-byte X25519 scalar), following the original libsignal
// curve25519sign construction: priv is used as-is, never negated: the
// derived public point's natural sign bit is instead stashed into the
// otherwise-always-zero top bit of the returned signature's s value.
func XEdDSASign(priv, message []byte) (signature []byte, err error) {
	a, err := edwards25519.NewScalar().SetBytesWithClamping(priv)
	if err != nil {
		return nil, fmt.Errorf("clamping private key: %w", err)
	}

	A := edwards25519.NewGeneratorPoint().ScalarBaseMult(a)
	Abytes := A.Bytes()

	Z := make([]byte, 64)
	if _, err = rand.Read(Z); err != nil {
		return nil, err
	}

	// The nonce hash uses priv's original bytes, not a's canonical
	// (mod-L-reduced) form - those differ, since a clamped X25519 scalar is
	// not itself reduced mod L.
	nonceInput := append(append([]byte{}, xeddsaNonceHashPrefix...), priv...)
	nonceInput = append(nonceInput, message...)
	nonceInput = append(nonceInput, Z...)
	nonceHash := sha512.Sum512(nonceInput)

	r, err := edwards25519.NewScalar().SetUniformBytes(nonceHash[:])
	if err != nil {
		return nil, fmt.Errorf("deriving nonce scalar: %w", err)
	}

	R := edwards25519.NewGeneratorPoint().ScalarBaseMult(r)
	Rbytes := R.Bytes()

	challengeInput := append(append([]byte{}, Rbytes...), Abytes...)
	challengeInput = append(challengeInput, message...)
	challengeHash := sha512.Sum512(challengeInput)

	h, err := edwards25519.NewScalar().SetUniformBytes(challengeHash[:])
	if err != nil {
		return nil, fmt.Errorf("deriving challenge scalar: %w", err)
	}

	s := edwards25519.NewScalar().MultiplyAdd(h, a, r)
	sBytes := s.Bytes()
	// s is always < L < 2^253, so its top 3 bits are always zero - safe to
	// steal the top one for A's natural sign bit.
	sBytes[31] |= Abytes[31] & 0x80

	return append(Rbytes, sBytes...), nil
}

// XEdDSAVerify verifies signature against message and the Curve25519 public
// key pub (the Montgomery u-coordinate), reversing XEdDSASign's construction.
func XEdDSAVerify(pub, message, signature []byte) bool {
	if len(pub) != 32 || len(signature) != ed25519.SignatureSize {
		return false
	}

	Abytes := montgomeryUToEdwards(pub)
	sig := append([]byte{}, signature...)
	Abytes[31] |= sig[63] & 0x80
	sig[63] &= 0x7f

	return ed25519.Verify(ed25519.PublicKey(Abytes), message, sig)
}

// montgomeryUToEdwards converts a Curve25519 Montgomery u-coordinate to its
// Edwards point encoding with the sign bit left at 0 - the caller (Verify)
// fills it in from the signature. y = (u - 1) / (u + 1) (mod p).
func montgomeryUToEdwards(u []byte) []byte {
	littleEndianU := make([]byte, len(u))
	for i, b := range u {
		littleEndianU[len(u)-i-1] = b
	}
	// Clear the input's top bit before reducing, matching the reference's
	// defensive publicKey[31] &= 0x7F - a valid Montgomery u is < p and this
	// bit shouldn't be set, but mask it explicitly rather than assume.
	littleEndianU[0] &= 0x7f

	uInt := new(big.Int).SetBytes(littleEndianU)
	uInt.Mod(uInt, curve25519P)

	num := new(big.Int).Sub(uInt, big.NewInt(1))
	num.Mod(num, curve25519P)
	denom := new(big.Int).Add(uInt, big.NewInt(1))
	denom.ModInverse(denom, curve25519P)

	y := num.Mul(num, denom)
	y.Mod(y, curve25519P)

	yBytes := y.Bytes()
	out := make([]byte, 32)
	for i, b := range yBytes {
		out[len(yBytes)-i-1] = b
	}
	return out
}
