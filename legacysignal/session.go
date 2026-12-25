// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package legacysignal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"fmt"
	"slices"

	"github.com/jim-ww/xochimilco/internal/pkcs7"
)

// maxSkipKeys bounds the number of skipped message keys cached per session,
// same rationale and limit as doubleratchet's keyBuffer.
const maxSkipKeys = 1000

type skippedKey struct {
	dhPub []byte
	msgNo uint32
	keys  messageKeys
}

// Session is an established legacy-OMEMO ratchet session between the local
// device and exactly one remote device.
type Session struct {
	dhr *dhRatchet

	chainKeySend []byte
	chainKeyRecv []byte
	sendNo       uint32
	recvNo       uint32
	prevSendNo   uint32

	ownIdentity  []byte // 33-byte serialized
	peerIdentity []byte // 33-byte serialized

	skipped []skippedKey
}

// NewActiveSession wraps CreateInitialMessage's result into a ready-to-send
// Session, as the initiating party.
func NewActiveSession(ownIdentityPriv, peerIdentityPub []byte, sess *session) (*Session, error) {
	ownIdentityPub, err := curvePublicFromPrivate(ownIdentityPriv)
	if err != nil {
		return nil, err
	}
	return &Session{
		dhr:          dhRatchetActive(sess.rootKey, sess.ratchetPub, sess.ratchetPriv, sess.peerDhPub),
		chainKeySend: sess.chainKey,
		ownIdentity:  serializeKey(ownIdentityPub),
		peerIdentity: serializeKey(peerIdentityPub),
	}, nil
}

// NewPassiveSession wraps ReceiveInitialMessage's result into a Session, as
// the responding party.
func NewPassiveSession(ownIdentityPriv, peerIdentityPub []byte, sess *session) (*Session, error) {
	ownIdentityPub, err := curvePublicFromPrivate(ownIdentityPriv)
	if err != nil {
		return nil, err
	}
	return &Session{
		dhr:          dhRatchetPassive(sess.rootKey, sess.ratchetPub, sess.ratchetPriv),
		chainKeySend: sess.chainKey,
		ownIdentity:  serializeKey(ownIdentityPub),
		peerIdentity: serializeKey(peerIdentityPub),
	}, nil
}

func encryptCBC(key, iv, plaintext []byte) ([]byte, error) {
	padded, err := pkcs7.Pad(plaintext, aes.BlockSize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	return ciphertext, nil
}

func decryptCBC(key, iv, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ciphertext is not aligned to block size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(padded, ciphertext)
	return pkcs7.Unpad(padded, aes.BlockSize)
}

// EncryptWhisperMessage encrypts plaintext under an already-established
// session, returning the fully framed (version byte + protobuf + MAC) bytes
// for a plain <key/> element.
func (s *Session) EncryptWhisperMessage(plaintext []byte) ([]byte, error) {
	if s.chainKeySend == nil {
		if err := s.dhStep(); err != nil {
			return nil, err
		}
	}

	var msgKeyMaterial []byte
	var err error
	s.chainKeySend, msgKeyMaterial, err = chainStep(s.chainKeySend)
	if err != nil {
		return nil, err
	}
	mk, err := deriveMessageKeys(msgKeyMaterial)
	if err != nil {
		return nil, err
	}

	ciphertext, err := encryptCBC(mk.cipherKey, mk.iv, plaintext)
	if err != nil {
		return nil, err
	}

	msg := whisperMessage{
		counter:         s.sendNo,
		previousCounter: s.prevSendNo,
		ratchetKey:      serializeKey(s.dhr.dhPub),
		ciphertext:      ciphertext,
	}
	s.sendNo++

	return encodeWhisperMessage(msg, mk.macKey, s.ownIdentity, s.peerIdentity), nil
}

// EncryptPreKeyWhisperMessage is EncryptWhisperMessage's counterpart for the
// very first message under a new session (the active party's only call),
// bundling the X3DH parameters the recipient needs to complete the session.
func EncryptPreKeyWhisperMessage(
	s *Session, plaintext []byte, ekPub []byte, preKeyID, signedPreKeyID, registrationID uint32,
) ([]byte, error) {
	whisperBytes, err := s.EncryptWhisperMessage(plaintext)
	if err != nil {
		return nil, err
	}

	pkwm := preKeyWhisperMessage{
		preKeyID:       preKeyID,
		baseKey:        serializeKey(ekPub),
		identityKey:    s.ownIdentity,
		message:        whisperBytes,
		registrationID: registrationID,
		signedPreKeyID: signedPreKeyID,
	}
	return encodePreKeyWhisperMessage(pkwm), nil
}

func (s *Session) dhStep() error {
	if s.dhr.peerDhPub == nil {
		return fmt.Errorf("cannot encrypt: no peer ratchet key known yet")
	}
	s.prevSendNo = s.sendNo
	s.sendNo = 0
	s.recvNo = 0
	_, sendKey, _, err := s.dhr.step(s.dhr.peerDhPub)
	if err != nil {
		return err
	}
	s.chainKeySend = sendKey
	return nil
}

// DecryptWhisperMessage decrypts an established-session message. An error
// leaves the session as it was: what a message says of the ratchet is only to
// be believed once authenticated.
func (s *Session) DecryptWhisperMessage(serialized []byte) (plaintext []byte, err error) {
	saved, savedDhr, savedSkipped := *s, *s.dhr, slices.Clone(s.skipped)
	defer func() {
		if err != nil {
			*s = saved
			*s.dhr = savedDhr
			s.skipped = savedSkipped
		}
	}()

	// The MAC covers the version byte + protobuf bytes, so it must be
	// verified with whichever chain/message key actually applies - but the
	// ratchet key inside tells us which DH step (if any) is needed first,
	// so parse (without MAC verification) before deriving keys.
	if len(serialized) <= 1+macSize {
		return nil, fmt.Errorf("serialized WhisperMessage too short")
	}
	if versionFromByte(serialized[0]) != currentVersion {
		return nil, fmt.Errorf("unsupported WhisperMessage version %d", versionFromByte(serialized[0]))
	}
	header, err := parseWhisperMessage(serialized[1 : len(serialized)-macSize])
	if err != nil {
		return nil, err
	}
	// header.ratchetKey is the wire (33-byte, DJB-type-prefixed) form;
	// s.dhr.peerDhPub and every skipped-key entry are keyed by the raw
	// 32-byte form, so normalize once up front rather than mixing the two
	// representations in comparisons.
	peerPub, err := parseKey(header.ratchetKey)
	if err != nil {
		return nil, err
	}

	// A late message, of this receiving chain or an earlier one. This comes
	// before looking at the ratchet key: an earlier chain's isn't a new one.
	if i := s.findSkipped(peerPub, header.counter); i >= 0 {
		plaintext, err := s.decryptWith(s.skipped[i].keys, serialized)
		if err != nil {
			return nil, err
		}
		s.skipped = slices.Delete(s.skipped, i, i+1)
		return plaintext, nil
	}

	if subtle.ConstantTimeCompare(peerPub, s.dhr.peerDhPub) != 1 {
		if err := s.skipMsgKeys(header.previousCounter); err != nil {
			return nil, err
		}
		s.prevSendNo = s.sendNo
		s.sendNo = 0
		s.recvNo = 0
		// step() advances past the current chain entirely (fresh dhPub,
		// rootKey moved twice) - both the send and recv chain keys it
		// returns must be kept, or chainKeySend is left pointing at a chain
		// that no longer corresponds to the ratchet's current state.
		_, sendKey, recvKey, err := s.dhr.step(peerPub)
		if err != nil {
			return nil, err
		}
		s.chainKeySend = sendKey
		s.chainKeyRecv = recvKey
	}

	var msgKeyMaterial []byte
	switch {
	case header.counter < s.recvNo:
		return nil, fmt.Errorf("no message key is cached for this message")
	case header.counter > s.recvNo:
		if err := s.skipMsgKeys(header.counter); err != nil {
			return nil, err
		}
		fallthrough
	default:
		s.chainKeyRecv, msgKeyMaterial, err = chainStep(s.chainKeyRecv)
		if err != nil {
			return nil, err
		}
		s.recvNo++
	}

	mk, err := deriveMessageKeys(msgKeyMaterial)
	if err != nil {
		return nil, err
	}
	return s.decryptWith(mk, serialized)
}

func (s *Session) decryptWith(mk messageKeys, serialized []byte) ([]byte, error) {
	msg, err := decodeWhisperMessage(serialized, mk.macKey, s.peerIdentity, s.ownIdentity)
	if err != nil {
		return nil, err
	}
	return decryptCBC(mk.cipherKey, mk.iv, msg.ciphertext)
}

func (s *Session) skipMsgKeys(until uint32) error {
	if until > s.recvNo+maxSkipKeys {
		return fmt.Errorf("cannot skip until %d, maximum is %d", until, s.recvNo+maxSkipKeys)
	}
	if s.chainKeyRecv == nil {
		return nil
	}
	for ; s.recvNo < until; s.recvNo++ {
		var msgKeyMaterial []byte
		var err error
		s.chainKeyRecv, msgKeyMaterial, err = chainStep(s.chainKeyRecv)
		if err != nil {
			return err
		}
		mk, err := deriveMessageKeys(msgKeyMaterial)
		if err != nil {
			return err
		}
		s.skipped = append(s.skipped, skippedKey{dhPub: s.dhr.peerDhPub, msgNo: s.recvNo, keys: mk})
		if len(s.skipped) > maxSkipKeys {
			s.skipped = s.skipped[len(s.skipped)-maxSkipKeys:]
		}
	}
	return nil
}

// findSkipped is the index in s.skipped of a message's key, -1 for none.
func (s *Session) findSkipped(dhPub []byte, msgNo uint32) int {
	return slices.IndexFunc(s.skipped, func(sk skippedKey) bool {
		return sk.msgNo == msgNo && subtle.ConstantTimeCompare(sk.dhPub, dhPub) == 1
	})
}
