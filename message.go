// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package xochimilco

import (
	"crypto/subtle"
	"encoding"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
)

// messageType identifies the message's type resp. its state and desired action.
type messageType byte

const (
	_ messageType = iota

	// sessOffer is Alice's initial message, asking Bob to upgrade their
	// conversation by advertising her X3DH parameters.
	sessOffer

	// sessAck is Bob's first answer, including his X3DH parameters as well as
	// a first nonsense message as a ciphertext to setup the Double Ratchet.
	sessAck

	// sessData are encrypted messages exchanged between the both parties.
	sessData

	// sessClose cancels a Xochimilco session. This is possible in each state
	// and might occur due to a regular closing as well as rejecting an identity
	// key.
	// A MITM can also send this. However, a MITM can also drop messages.
	sessClose

	// Prefix indicates the beginning of an encoded message.
	Prefix string = "!XO!"

	// Suffix indicates the end of an encoded message.
	Suffix string = "!OX!"
)

// marshalMessage creates the entire encoded message from a struct.
func marshalMessage(t messageType, m encoding.BinaryMarshaler) (out string, err error) {
	b := new(strings.Builder)

	_, _ = fmt.Fprint(b, Prefix)
	_, _ = fmt.Fprint(b, int(t))

	data, err := m.MarshalBinary()
	if err != nil {
		return
	}

	b64 := base64.NewEncoder(base64.StdEncoding, b)
	if _, err = b64.Write(data); err != nil {
		return
	}
	if err = b64.Close(); err != nil {
		return
	}

	_, _ = fmt.Fprint(b, Suffix)

	out = b.String()
	return
}

// unmarshalMessage recreates the struct for an encoded message.
func unmarshalMessage(in string) (t messageType, m interface{}, err error) {
	if !strings.HasPrefix(in, Prefix) || !strings.HasSuffix(in, Suffix) {
		err = fmt.Errorf("message string misses pre- and/or suffix")
		return
	}

	switch t = messageType(in[len(Prefix)] - '0'); t {
	case sessOffer:
		m = new(offerMessage)
	case sessAck:
		m = new(ackMessage)
	case sessData:
		m = new(dataMessage)
	case sessClose:
		m = new(closeMessage)
	default:
		err = fmt.Errorf("unsupported message type %d", t)
		return
	}

	data, err := base64.StdEncoding.DecodeString(in[len(Prefix)+1 : len(in)-len(Suffix)])
	if err != nil {
		return
	}

	err = m.(encoding.BinaryUnmarshaler).UnmarshalBinary(data)

	return
}

// offerMessage is the initial sessOffer message, announcing Alice's public
// Ed25519 Identity Key (32 byte), her X25519 signed prekey (32 byte), her
// X25519 one-time prekey (32 byte), and the signed prekey's signature (64
// byte). This is Xochimilco's equivalent of an OMEMO bundle, reduced to the one
// signed prekey and the one one-time prekey of this session.
type offerMessage struct {
	idKey []byte
	spKey []byte
	opKey []byte
	spSig []byte
}

// offerMessageLen is an offerMessage's byte length.
const offerMessageLen = 32 + 32 + 32 + 64

func (msg offerMessage) MarshalBinary() (data []byte, err error) {
	data = make([]byte, offerMessageLen)

	copy(data[:32], msg.idKey)
	copy(data[32:64], msg.spKey)
	copy(data[64:96], msg.opKey)
	copy(data[96:], msg.spSig)

	return
}

func (msg *offerMessage) UnmarshalBinary(data []byte) (err error) {
	if len(data) != offerMessageLen {
		return fmt.Errorf("sessOffer payload MUST be of %d byte", offerMessageLen)
	}

	msg.idKey = make([]byte, 32)
	msg.spKey = make([]byte, 32)
	msg.opKey = make([]byte, 32)
	msg.spSig = make([]byte, 64)

	copy(msg.idKey, data[:32])
	copy(msg.spKey, data[32:64])
	copy(msg.opKey, data[64:96])
	copy(msg.spSig, data[96:])

	return
}

// ackMessage is the second sessAck message for Bob to acknowledge Alice's
// sessOffer, finishing X3DH and starting his Double Ratchet. The fields are
// Bob's Ed25519 public key (32 byte), his ephemeral X25519 key (32 byte) and an
// initial key transport message, an OMEMOAuthenticatedMessage without a
// payload.
type ackMessage struct {
	idKey  []byte
	eKey   []byte
	cipher []byte
}

func (msg ackMessage) MarshalBinary() (data []byte, err error) {
	data = make([]byte, 32+32+len(msg.cipher))

	copy(data[:32], msg.idKey)
	copy(data[32:64], msg.eKey)
	copy(data[64:], msg.cipher)

	return
}

func (msg *ackMessage) UnmarshalBinary(data []byte) (err error) {
	if len(data) <= 32+32 {
		return fmt.Errorf("sessAck payload MUST be >= 64 byte")
	}

	msg.idKey = make([]byte, 32)
	msg.eKey = make([]byte, 32)
	msg.cipher = make([]byte, len(data)-64)

	copy(msg.idKey, data[:32])
	copy(msg.eKey, data[32:64])
	copy(msg.cipher, data[64:])

	return
}

// dataMessage is the sessData message for the bidirectional exchange of
// encrypted data. As OMEMO demands, the payload is encrypted with a fresh
// random key while only this key material - the key and the payload's
// authentication tag - is passed through the Double Ratchet.
//
// The keyMaterial field holds an OMEMOAuthenticatedMessage, the payload field
// the AES-256-CBC encrypted payload. Both are of a dynamic length. Thus, the
// keyMaterial's length is prefixed as an uint16.
type dataMessage struct {
	keyMaterial []byte
	payload     []byte
}

func (msg dataMessage) MarshalBinary() (data []byte, err error) {
	if len(msg.keyMaterial) >= 1<<16 {
		return nil, fmt.Errorf("sessData's key material MUST be shorter than %d byte", 1<<16)
	}

	data = make([]byte, 2, 2+len(msg.keyMaterial)+len(msg.payload))
	binary.BigEndian.PutUint16(data, uint16(len(msg.keyMaterial)))

	data = append(data, msg.keyMaterial...)
	data = append(data, msg.payload...)

	return
}

func (msg *dataMessage) UnmarshalBinary(data []byte) (err error) {
	if len(data) < 2 {
		return fmt.Errorf("sessData payload is too short")
	}

	keyMaterialLen := int(binary.BigEndian.Uint16(data[:2]))
	if len(data) < 2+keyMaterialLen {
		return fmt.Errorf("sessData payload is shorter than its key material")
	}

	msg.keyMaterial = data[2 : 2+keyMaterialLen]
	msg.payload = data[2+keyMaterialLen:]

	return
}

// closeMessage is the bidirectional sessClose message. Its payload ix 0xff.
type closeMessage []byte

func (msg closeMessage) MarshalBinary() (data []byte, err error) {
	return msg, nil
}

func (msg *closeMessage) UnmarshalBinary(data []byte) (err error) {
	if subtle.ConstantTimeCompare(data, []byte{0xff}) != 1 {
		err = fmt.Errorf("sessClose has an inavlid payload")
	} else {
		*msg = data
	}

	return
}
