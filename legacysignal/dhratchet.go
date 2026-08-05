// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements the Diffie-Hellman ratchet, structurally identical
// to xochimilco/doubleratchet's dh_ratchet.go (both implement the same
// canonical Double Ratchet Algorithm specification) but keyed by this
// package's own ratchetStep (KDF domain "WhisperRatchet") rather than
// doubleratchet's "OMEMO Root Chain".

package legacysignal

import "crypto/ecdh"
import "crypto/rand"

func dhKeyPair() (pub, priv []byte, err error) {
	curve := ecdh.X25519()
	private, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return private.PublicKey().Bytes(), private.Bytes(), nil
}

func dh(priv, pub []byte) ([]byte, error) {
	curve := ecdh.X25519()
	private, err := curve.NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	public, err := curve.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return private.ECDH(public)
}

// dhRatchet mirrors doubleratchet's dhRatchet - see that package for the
// algorithm's rationale.
type dhRatchet struct {
	rootKey   []byte
	dhPub     []byte
	dhPriv    []byte
	peerDhPub []byte

	isActive      bool
	isInitialized bool
}

func dhRatchetActive(rootKey, dhPub, dhPriv, peerDhPub []byte) *dhRatchet {
	return &dhRatchet{isActive: true, isInitialized: true, rootKey: rootKey, dhPub: dhPub, dhPriv: dhPriv, peerDhPub: peerDhPub}
}

func dhRatchetPassive(rootKey, dhPub, dhPriv []byte) *dhRatchet {
	return &dhRatchet{isActive: false, rootKey: rootKey, dhPub: dhPub, dhPriv: dhPriv}
}

// step performs a DH ratchet step, identical in shape to doubleratchet's.
func (r *dhRatchet) step(peerDhPub []byte) (dhPub, sendKey, recvKey []byte, err error) {
	if r.isActive && !r.isInitialized {
		// unreachable: dhRatchetActive always constructs with isInitialized
		// true, since legacysignal's initial sending chain is established
		// directly by CreateInitialMessage rather than lazily on first
		// Encrypt (see session.go) - kept only for symmetry with
		// doubleratchet's structure.
		dhPub = r.dhPub
		r.isInitialized = true
		return
	}

	r.peerDhPub = peerDhPub

	recvDH, err := dh(r.dhPriv, r.peerDhPub)
	if err != nil {
		return
	}
	r.rootKey, recvKey, err = ratchetStep(r.rootKey, recvDH)
	if err != nil {
		return
	}

	r.dhPub, r.dhPriv, err = dhKeyPair()
	if err != nil {
		return
	}
	dhPub = r.dhPub

	sendDH, err := dh(r.dhPriv, r.peerDhPub)
	if err != nil {
		return
	}
	r.rootKey, sendKey, err = ratchetStep(r.rootKey, sendDH)
	return
}
