// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements X3DH session establishment, verified against
// github.com/janimo/textsecure/axolotl/ratchet.go's
// initializeSenderSession/initializeReceiverSession. The DH-chain shape
// (four DH computations: IK-SPK, EK-IK, EK-SPK, EK-OPK) matches OMEMO 2's
// profile (xochimilco/x3dh) - the differences are the 32-byte 0xff
// diversifier prefix, the "WhisperText" HKDF split of the raw DH-chain
// output into (rootKey, chainKey), and - the part that actually differs
// operationally, not just cosmetically - the initiating party performing
// one additional DH-ratchet step immediately (against a freshly generated
// ratchet keypair and the peer's signed prekey) before the session is ready
// to send, while the responding party's initial sending chain is exactly
// the "WhisperText"-derived chain key with no extra step, using their
// existing signed prekey pair directly as their first ratchet keypair.
package legacysignal

import (
	"bytes"
	"crypto/ecdh"
	"fmt"

	"github.com/jim-ww/xochimilco/x3dh"
)

var diversifier = bytes.Repeat([]byte{0xff}, 32)

// CreateNewSpk creates a new X25519 signed prekey, signing its serialized
// (33-byte, DJB-type-prefixed) public form with idPriv's Curve25519
// identity key via XEdDSA - matching how a receiver verifies it in
// CreateInitialMessage/bundle handling.
func CreateNewSpk(idPriv []byte) (spkPub, spkPriv, spkSig []byte, err error) {
	spkPub, spkPriv, err = dhKeyPair()
	if err != nil {
		return
	}
	spkSig, err = x3dh.XEdDSASign(idPriv, serializeKey(spkPub))
	return
}

// CreateNewOpk creates a new X25519 one-time prekey.
func CreateNewOpk() (opkPub, opkPriv []byte, err error) {
	return dhKeyPair()
}

func curvePublicFromPrivate(priv []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("parsing curve25519 private key: %w", err)
	}
	return p.PublicKey().Bytes(), nil
}

func dhChain(steps [][2][]byte) ([]byte, error) {
	out := make([]byte, 0, len(steps)*32)
	for _, s := range steps {
		d, err := dh(s[0], s[1])
		if err != nil {
			return nil, err
		}
		out = append(out, d...)
	}
	return out, nil
}

// session is the ready-to-use state CreateInitialMessage/ReceiveInitialMessage
// produce, sufficient to construct a DoubleRatchet (session.go).
type session struct {
	rootKey     []byte
	chainKey    []byte
	ratchetPub  []byte
	ratchetPriv []byte
	peerDhPub   []byte // nil for the responding party until a message actually arrives
}

// CreateInitialMessage establishes a session as the initiating party
// against a peer's published bundle material, and returns the ephemeral
// (X3DH base) key that MUST accompany the resulting PreKeyWhisperMessage.
func CreateInitialMessage(idPriv, peerIdPub, spkPub, spkSig, opkPub []byte) (sess *session, ekPub []byte, err error) {
	if len(peerIdPub) != 32 {
		err = fmt.Errorf("invalid peer identity key size")
		return
	}
	if len(opkPub) != 32 {
		err = fmt.Errorf("a one-time prekey MUST be used for the key agreement")
		return
	}
	if !x3dh.XEdDSAVerify(peerIdPub, serializeKey(spkPub), spkSig) {
		err = fmt.Errorf("invalid SPK signature")
		return
	}

	var ekPriv []byte
	ekPub, ekPriv, err = dhKeyPair()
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

	rootKey0, _, err := deriveRootAndChain(append(append([]byte{}, diversifier...), dhOut...))
	if err != nil {
		return
	}

	ratchetPub, ratchetPriv, err := dhKeyPair()
	if err != nil {
		return
	}
	stepDH, err := dh(ratchetPriv, spkPub)
	if err != nil {
		return
	}
	rootKey1, chainKey, err := ratchetStep(rootKey0, stepDH)
	if err != nil {
		return
	}

	sess = &session{
		rootKey:     rootKey1,
		chainKey:    chainKey,
		ratchetPub:  ratchetPub,
		ratchetPriv: ratchetPriv,
		peerDhPub:   spkPub,
	}
	return
}

// ReceiveInitialMessage completes a session as the responding party, using
// the local SPK/OPK key pair a peer's PreKeyWhisperMessage claims to have
// used. The responding party's first ratchet keypair is its own signed
// prekey pair, reused directly - no fresh key is generated here.
func ReceiveInitialMessage(idPriv, peerIdPub, spkPub, spkPriv, opkPriv, ekPub []byte) (sess *session, err error) {
	if len(peerIdPub) != 32 {
		err = fmt.Errorf("invalid peer identity key size")
		return
	}
	if len(opkPriv) != 32 {
		err = fmt.Errorf("a one-time prekey MUST be used for the key agreement")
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

	rootKey, chainKey, err := deriveRootAndChain(append(append([]byte{}, diversifier...), dhOut...))
	if err != nil {
		return
	}

	sess = &session{
		rootKey:     rootKey,
		chainKey:    chainKey,
		ratchetPub:  spkPub,
		ratchetPriv: spkPriv,
		peerDhPub:   nil,
	}
	return
}
