// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// Package x3dh implements the Extended Triple Diffie-Hellman (X3DH) key
// agreement protocol as profiled by OMEMO, XEP-0384 version 0.9[4].
//
// The original X3DH algorithm by Marlinspike and Perrin[0] provides a certain
// amount of leeway. OMEMO fixes those parameters as follows. The used curve is
// the Curve25519 resp. X25519 as the ECDH function, SHA-256 is the hash
// function and "OMEMO X3DH" is the HKDF info string.
//
// OMEMO demands that every key agreement uses a one-time prekey (OPK) next to
// the signed prekey (SPK); key exchanges without an OPK MUST be rejected. Thus,
// four Diffie-Hellman calculations are performed.
//
// Instead of XEdDSA[1], this package follows OMEMO's second option and uses
// Ed25519 identity keys (IK). Those keys are always transferred in their
// Ed25519 form and are mapped to their X25519 equivalent for each DH
// calculation, as described in RFC 7748[2] or this nice blog post by Filippo
// Valsorda[3].
//
//	[0] https://signal.org/docs/specifications/x3dh/
//	[1] https://signal.org/docs/specifications/xeddsa/
//	[2] https://tools.ietf.org/html/rfc7748#section-4.1
//	[3] https://blog.filippo.io/using-ed25519-keys-for-encryption/
//	[4] https://xmpp.org/extensions/xep-0384.html
//
// The normal procedure is:
//
//  1. Bob creates a signed prekey (SPK) and one-time prekeys (OPK) and
//     publishes them; CreateNewSpk and CreateNewOpk.
//  2. Alice fetches Bob's SPK including the signature as well as one OPK and
//     crafts an initial message; CreateInitialMessage.
//  3. Bob receives this message and calculates the same session parameters.
package x3dh

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

const (
	x25519SharedSecretSize = 32
)

// infoString is the HKDF info as demanded by OMEMO, XEP-0384.
const infoString = "OMEMO X3DH"

// createKeyPair creates a new X25519 key pair.
func createKeyPair() (pub, priv []byte, err error) {
	curve := ecdh.X25519()
	privateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	return privateKey.PublicKey().Bytes(), privateKey.Bytes(), nil
}

// CreateNewSpk creates a new X25519 signed prekey (SPK), both the public and
// private part. The public part is signed by the identity key.
//
// The resulting triple (public IK, public SPK, signed public SPK) should be
// either sent to a peer or published on some keyserver. Based on this data,
// another peer can initiate a session by the CreateInitialMessage function.
//
// OMEMO suggests to rotate the SPK once a week to once a month and to keep the
// old private part for another rotation period.
func CreateNewSpk(idKey ed25519.PrivateKey) (spkPub, spkPriv, spkSig []byte, err error) {
	spkPub, spkPriv, err = createKeyPair()
	if err != nil {
		return
	}

	spkSig = ed25519.Sign(idKey, spkPub)
	return
}

// CreateNewOpk creates a new X25519 one-time prekey (OPK), both the public and
// private part.
//
// OMEMO demands that a key agreement always uses a one-time prekey. A published
// bundle SHOULD contain around 100 and MUST contain at least 25 of them. A
// public OPK MUST NOT be used for more than one key agreement; its private part
// MUST be deleted afterwards.
func CreateNewOpk() (opkPub, opkPriv []byte, err error) {
	return createKeyPair()
}

// kdf derives a session key based on a SHA-256 HKDF from the DH parameters.
//
// Internally the input key material (concatenated DH values) is prefixed by 32
// 0xff bytes, as the X3DH specification demands for Curve25519. For the HKDF,
// OMEMO's "OMEMO X3DH" is used as the info.
func kdf(km []byte) (out []byte, err error) {
	return kdfWithInfo(km, infoString)
}

// kdfWithInfo is kdf parametrized by the HKDF info string, shared with the
// legacy OMEMO profile (x3dh_legacy.go), which uses a different info string.
func kdfWithInfo(km []byte, info string) (out []byte, err error) {
	in := append(bytes.Repeat([]byte{0xff}, 32), km...)
	out, err = hkdf.Key(sha256.New, in, bytes.Repeat([]byte{0x00}, sha256.Size), info, 32)
	return
}

// dhChain performs the given Diffie-Hellman calculations and concatenates their
// outputs, resulting in the X3DH key material.
func dhChain(dhSteps [][2][]byte) (dhOut []byte, err error) {
	curve := ecdh.X25519()
	dhOut = make([]byte, 0, len(dhSteps)*x25519SharedSecretSize)

	for _, dhStep := range dhSteps {
		privateKey, err := curve.NewPrivateKey(dhStep[0])
		if err != nil {
			return nil, err
		}

		publicKey, err := curve.NewPublicKey(dhStep[1])
		if err != nil {
			return nil, err
		}

		dhTmp, err := privateKey.ECDH(publicKey)
		if err != nil {
			return nil, err
		}

		dhOut = append(dhOut, dhTmp...)
	}

	return
}

// CreateInitialMessage based on the peer's published signed prekey and one of
// its one-time prekeys.
//
// This function must be called by the active opening party, X3DH's Alice.
// Internally an ephemeral key (X25519) will be generated and used with the
// X25519 equivalent of the two identity keys as well as the peer's prekeys to
// establish an ECDH secret. The associated data are the concatenation of the
// two Ed25519 public identity keys, starting with the initiating party's one.
func CreateInitialMessage(
	idKey ed25519.PrivateKey, peerIdKey ed25519.PublicKey, spkPub, spkSig, opkPub []byte,
) (sessKey, associatedData, ekPub []byte, err error) {
	if len(peerIdKey) != ed25519.PublicKeySize {
		err = fmt.Errorf("invalid peer public key size")
		return
	}

	if len(opkPub) != 32 {
		err = fmt.Errorf("a one-time prekey MUST be used for the key agreement")
		return
	}

	if !ed25519.Verify(peerIdKey, spkPub, spkSig) {
		err = fmt.Errorf("invalid SPK signature")
		return
	}

	var ekPriv []byte
	ekPub, ekPriv, err = createKeyPair()
	if err != nil {
		return
	}

	idXKey := ed25519PrivateKeyToCurve25519(idKey)
	peerIdXKey := ed25519PublicKeyToCurve25519(peerIdKey)

	dhOut, err := dhChain([][2][]byte{
		{idXKey, spkPub},
		{ekPriv, peerIdXKey},
		{ekPriv, spkPub},
		{ekPriv, opkPub},
	})
	if err != nil {
		return
	}

	sessKey, err = kdf(dhOut)
	if err != nil {
		return
	}

	associatedData = append(idKey.Public().(ed25519.PublicKey), []byte(peerIdKey)...)
	return
}

// ReceiveInitialMessage handles the initial message from the active party.
//
// Therefore the same calculation is performed as for CreateInitialMessage,
// just in reverse.
func ReceiveInitialMessage(
	idKey ed25519.PrivateKey, peerIdKey ed25519.PublicKey, spkPriv, opkPriv, ekPub []byte,
) (sessKey, associatedData []byte, err error) {
	if len(peerIdKey) != ed25519.PublicKeySize {
		err = fmt.Errorf("invalid peer public key size")
		return
	}

	if len(opkPriv) != 32 {
		err = fmt.Errorf("a one-time prekey MUST be used for the key agreement")
		return
	}

	idXKey := ed25519PrivateKeyToCurve25519(idKey)
	peerIdXKey := ed25519PublicKeyToCurve25519(peerIdKey)

	dhOut, err := dhChain([][2][]byte{
		{spkPriv, peerIdXKey},
		{idXKey, ekPub},
		{spkPriv, ekPub},
		{opkPriv, ekPub},
	})
	if err != nil {
		return
	}

	sessKey, err = kdf(dhOut)
	if err != nil {
		return
	}

	associatedData = append([]byte(peerIdKey), idKey.Public().(ed25519.PublicKey)...)
	return
}
