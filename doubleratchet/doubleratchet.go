// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// Package doubleratchet implements the Double Ratchet Algorithm as profiled by
// OMEMO, XEP-0384 version 0.9[1].
//
// The Double Ratchet Algorithm by Perrin and Marlinspike[0] is to be used by
// two parties to exchange encrypted messages based on a shared secret. Thus, a
// key agreement protocol needs to be used first, e.g., X3DH as also implemented
// in this repository.
//
// OMEMO fixes the specification's parameters as follows.
//
// For the Diffie-Hellman key exchange, X25519 based on Curve25519 is used.
//
// The key derivation functions, both for the root key chain as well as the
// sending and receiving chains, are based on SHA-256. KDF_RK is an HKDF with
// the "OMEMO Root Chain" info, KDF_CK is an HMAC keyed by the chain key with
// the single byte constants 0x01 for the message key and 0x02 for the next
// chain key.
//
// For AEAD encryption, AES-256 is used in CBC mode. To fit the AES block size,
// the input is padded with PKCS#7. The authentication tag is an HMAC-SHA-256
// over the associated data concatenated with the serialized OMEMOMessage,
// truncated to 16 bytes.
//
// This implementation does not perform the optional header encryption. Each
// message header contains the sender's current DH public key next to its
// position within the current sending chain and the previous chain length.
// This data is not confidential. Headers and ciphertexts are exchanged as
// OMEMO's OMEMOMessage and OMEMOAuthenticatedMessage structures, encoded as
// Protocol Buffers.
//
// A buffer to allow skipping lost or out-of-order messages is implemented,
// holding OMEMO's recommendation of 1000 skipped message keys per session,
// discarded on a FIFO basis. Furthermore, a single message MUST NOT skip more
// than 1000 message keys. This is a compromise between a very lossy link and
// the possibility for an attacker to reserve lots of memory resp. burn CPU
// cycles on the victim's machine.
//
//	[0] https://signal.org/docs/specifications/doubleratchet/
//	[1] https://xmpp.org/extensions/xep-0384.html
package doubleratchet

import (
	"crypto/subtle"
	"fmt"
	"slices"
)

const (
	// rootChainInfo is the HKDF info of KDF_RK, as demanded by OMEMO.
	rootChainInfo = "OMEMO Root Chain"

	// msgKeyMaterialInfo is the HKDF info to derive the encryption key,
	// authentication key and IV from a message key, as demanded by OMEMO.
	msgKeyMaterialInfo = "OMEMO Message Key Material"

	// macSize is the length of a truncated authentication tag; OMEMO demands
	// tags of 16 bytes / 128 bits.
	macSize = 16

	// maxSkip is the maximum amount of message keys to be skipped by a single
	// message. The Double Ratchet Algorithm specification names this MAX_SKIP.
	maxSkip = 1000
)

// DoubleRatchet implements the Double Ratchet Algorithm.
//
// This allows sending and receiving PFS encrypted messages. It is also possible
// to skipp a certain amount of messages or decrypt them out of order.
//
// For the Double Ratchet's initialization, the roles of an active and passive
// part (Alice and Bob) needs to be assigned the used application protocol.
// After the first two messages - starting with Alice, bob follows - the order
// of encryption and decryption calls is no longer relevant. However, Alice MUST
// send her first message to Bob in order to synchronize the internal state.
//
// The implementation design and chosen algorithms were documented in this
// package's documentation.
type DoubleRatchet struct {
	associatedData []byte

	dhr *dhRatchet

	peerDhPub    []byte
	chainKeySend []byte
	chainKeyRecv []byte

	sendNo     uint32
	recvNo     uint32
	prevSendNo uint32

	msgKeyBuffer *keyBuffer
}

// CreateActive creates a Double Ratchet for the active part, Alice.
//
// The active peer MUST send the first message.
func CreateActive(sessKey, associatedData, peerDhPub []byte) (dr *DoubleRatchet, err error) {
	dhr, err := dhRatchetActive(sessKey, peerDhPub)
	if err != nil {
		return
	}

	dr = &DoubleRatchet{
		associatedData: associatedData,
		dhr:            dhr,
		peerDhPub:      peerDhPub,
		msgKeyBuffer:   newKeyBuffer(),
	}
	return
}

// CreatePassive creates a Double Ratchet for the passive part, Bob.
//
// The passive peer MUST receive a message first.
func CreatePassive(sessKey, associatedData, dhPub, dhPriv []byte) (dr *DoubleRatchet, err error) {
	dhr, err := dhRatchetPassive(sessKey, dhPub, dhPriv)
	if err != nil {
		return
	}

	dr = &DoubleRatchet{
		associatedData: associatedData,
		dhr:            dhr,
		msgKeyBuffer:   newKeyBuffer(),
	}
	return
}

// dhStep performs a Diffie-Hellman ratchet step.
//
// This is performed automatically if the other party's DH ratchet has proceeded
// or for the active part's initial encrypted message.
func (dr *DoubleRatchet) dhStep() (err error) {
	dr.prevSendNo = dr.sendNo
	dr.sendNo = 0
	dr.recvNo = 0

	_, dr.chainKeySend, dr.chainKeyRecv, err = dr.dhr.step(dr.peerDhPub)
	return
}

// Encrypt a plaintext message for the other party.
//
// The resulting ciphertext will include the necessary header.
func (dr *DoubleRatchet) Encrypt(plaintext []byte) (ciphertext []byte, err error) {
	if dr.chainKeySend == nil {
		err = dr.dhStep()
		if err != nil {
			return
		}
	}

	var msgKey []byte
	dr.chainKeySend, msgKey, err = chainKdf(dr.chainKeySend)
	if err != nil {
		return
	}

	header := omemoMessage{
		dhPub:  dr.dhr.dhPub,
		prevNo: dr.prevSendNo,
		msgNo:  dr.sendNo,
	}
	dr.sendNo++

	return encrypt(msgKey, header, plaintext, dr.associatedData)
}

// skipMsgKeys caches future message keys in the current receiving chain.
//
// This might be necessary if received messages are either lost or out of order.
func (dr *DoubleRatchet) skipMsgKeys(until uint32) (err error) {
	if until > dr.recvNo+maxSkip {
		return fmt.Errorf("cannot skip until %d, maximum is %d", until, dr.recvNo+maxSkip)
	}

	// Cannot skip messages without an existing receiving chain. This happens in
	// an initial state before the first complete key exchange.
	if dr.chainKeyRecv == nil {
		return
	}

	for ; dr.recvNo < until; dr.recvNo++ {
		var msgKey []byte
		dr.chainKeyRecv, msgKey, err = chainKdf(dr.chainKeyRecv)
		if err != nil {
			return
		}

		dr.msgKeyBuffer.insert(dr.peerDhPub, dr.recvNo, msgKey)
	}

	return
}

// Decrypt an OMEMOAuthenticatedMessage from the other party.
//
// The encryption is an AEAD encryption. Thus, a changed message should be
// detected and result in an error, which leaves the session as it was: what
// a message says of the ratchet is only to be believed once authenticated.
func (dr *DoubleRatchet) Decrypt(ciphertext []byte) (plaintext []byte, err error) {
	saved, savedDhr, savedKeys := *dr, *dr.dhr, slices.Clone(dr.msgKeyBuffer.keys)
	defer func() {
		if err != nil {
			*dr = saved
			*dr.dhr = savedDhr
			dr.msgKeyBuffer.keys = savedKeys
		}
	}()

	authMsg, err := parseOmemoAuthenticatedMessage(ciphertext)
	if err != nil {
		return
	}

	header, err := parseOmemoMessage(authMsg.message)
	if err != nil {
		return
	}

	// A late message, of this receiving chain or an earlier one. This comes
	// before looking at the ratchet key: an earlier chain's isn't a new one.
	if msgKey, findErr := dr.msgKeyBuffer.find(header.dhPub, header.msgNo); findErr == nil {
		plaintext, err = decrypt(msgKey, authMsg, header, dr.associatedData)
		if err == nil {
			dr.msgKeyBuffer.remove(header.dhPub, header.msgNo)
		}
		return
	}

	if subtle.ConstantTimeCompare(header.dhPub, dr.peerDhPub) != 1 {
		err = dr.skipMsgKeys(header.prevNo)
		if err != nil {
			return
		}

		dr.peerDhPub = header.dhPub

		err = dr.dhStep()
		if err != nil {
			return
		}
	}

	var msgKey []byte
	switch {
	case header.msgNo < dr.recvNo:
		err = fmt.Errorf("no message key is cached for this message")
		return

	case header.msgNo > dr.recvNo:
		err = dr.skipMsgKeys(header.msgNo)
		if err != nil {
			return
		}
		fallthrough

	case header.msgNo == dr.recvNo:
		dr.chainKeyRecv, msgKey, err = chainKdf(dr.chainKeyRecv)
		if err != nil {
			return
		}
		dr.recvNo++
	}

	return decrypt(msgKey, authMsg, header, dr.associatedData)
}
