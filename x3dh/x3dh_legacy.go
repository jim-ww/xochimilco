// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements the X3DH-style key agreement used by legacy OMEMO
// (eu.siacs.conversations.axolotl, pre-XEP-0384 standardization). Unlike
// x3dh.go's OMEMO 2 profile, identity keys are native Curve25519 - there is
// no Ed25519 wire form and no birational conversion for the identity key;
// the signed prekey is instead signed via XEdDSA (xeddsa.go) directly over
// the Curve25519 identity key. The DH-chain shape (IK-SPK, EK-IK, EK-SPK,
// EK-OPK) and one-time-prekey requirement are unchanged from the OMEMO 2
// profile.
package x3dh

import (
	"crypto/ecdh"
	"fmt"
)

// legacyInfoString is the HKDF info used to derive the legacy session key
// from the X3DH DH-chain output.
//
// TODO: legacy OMEMO predates any published X3DH profile and libsignal's
// contemporary SessionBuilder does not derive its root key via a
// discriminator-prefixed HKDF the way this package's OMEMO 2 kdf() does.
// This value has NOT been verified against a real legacy client (Conversations/
// Gajim/ChatSecure) and MUST be confirmed - or replaced with whatever those
// implementations actually use - before this code is relied on for real
// interop.
const legacyInfoString = "OMEMO Legacy X3DH"

// legacyKdf mirrors kdf (x3dh.go) but with legacyInfoString - see its TODO.
func legacyKdf(km []byte) ([]byte, error) {
	return kdfWithInfo(km, legacyInfoString)
}

// curvePublicFromPrivate derives priv's X25519 public key.
func curvePublicFromPrivate(priv []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("parsing curve25519 private key: %w", err)
	}
	return p.PublicKey().Bytes(), nil
}

// CreateNewSpkLegacy creates a new X25519 signed prekey (SPK), signing its
// public part with idPriv's Curve25519 identity key via XEdDSA.
func CreateNewSpkLegacy(idPriv []byte) (spkPub, spkPriv, spkSig []byte, err error) {
	spkPub, spkPriv, err = createKeyPair()
	if err != nil {
		return
	}

	spkSig, err = XEdDSASign(idPriv, spkPub)
	return
}

// CreateInitialMessageLegacy is CreateInitialMessage's legacy-OMEMO
// counterpart: idPriv/peerIdPub are native Curve25519 identity keys (no
// Ed25519 form), and spkSig is verified via XEdDSA rather than plain
// Ed25519.
func CreateInitialMessageLegacy(
	idPriv, peerIdPub, spkPub, spkSig, opkPub []byte,
) (sessKey, associatedData, ekPub []byte, err error) {
	if len(peerIdPub) != 32 {
		err = fmt.Errorf("invalid peer public key size")
		return
	}
	if len(opkPub) != 32 {
		err = fmt.Errorf("a one-time prekey MUST be used for the key agreement")
		return
	}
	if !XEdDSAVerify(peerIdPub, spkPub, spkSig) {
		err = fmt.Errorf("invalid SPK signature")
		return
	}

	idPub, err := curvePublicFromPrivate(idPriv)
	if err != nil {
		return
	}

	var ekPriv []byte
	ekPub, ekPriv, err = createKeyPair()
	if err != nil {
		return
	}

	dhOut, err := dhChain([][2][]byte{
		{idPriv, spkPub},
		{ekPriv, peerIdPub},
		{ekPriv, spkPub},
		{ekPriv, opkPub},
	})
	if err != nil {
		return
	}

	sessKey, err = legacyKdf(dhOut)
	if err != nil {
		return
	}

	associatedData = append(append([]byte{}, idPub...), peerIdPub...)
	return
}

// ReceiveInitialMessageLegacy is ReceiveInitialMessage's legacy-OMEMO
// counterpart.
func ReceiveInitialMessageLegacy(
	idPriv, peerIdPub, spkPriv, opkPriv, ekPub []byte,
) (sessKey, associatedData []byte, err error) {
	if len(peerIdPub) != 32 {
		err = fmt.Errorf("invalid peer public key size")
		return
	}
	if len(opkPriv) != 32 {
		err = fmt.Errorf("a one-time prekey MUST be used for the key agreement")
		return
	}

	idPub, err := curvePublicFromPrivate(idPriv)
	if err != nil {
		return
	}

	dhOut, err := dhChain([][2][]byte{
		{spkPriv, peerIdPub},
		{idPriv, ekPub},
		{spkPriv, ekPub},
		{opkPriv, ekPub},
	})
	if err != nil {
		return
	}

	sessKey, err = legacyKdf(dhOut)
	if err != nil {
		return
	}

	associatedData = append(append([]byte{}, peerIdPub...), idPub...)
	return
}
