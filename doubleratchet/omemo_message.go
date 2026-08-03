// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements OMEMO's message structures, OMEMOMessage.proto and
// OMEMOAuthenticatedMessage.proto, as defined in XEP-0384's Protobuf Schema.
//
// 	message OMEMOMessage {
// 	    required uint32 n          = 1;
// 	    required uint32 pn         = 2;
// 	    required bytes  dh_pub     = 3;
// 	    optional bytes  ciphertext = 4;
// 	}
//
// 	message OMEMOAuthenticatedMessage {
// 	    required bytes mac     = 1;
// 	    required bytes message = 2; // Byte-encoding of an OMEMOMessage
// 	}
//
// Instead of depending on a Protocol Buffers library, those two rather simple
// structures are marshalled and parsed by hand. Fields are always serialized in
// ascending field number order, resulting in a deterministic encoding. As the
// authentication covers the serialized OMEMOMessage, a received message's bytes
// are kept around instead of being re-serialized.

package doubleratchet

import (
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// protobuf wire types, only those two are used by OMEMO's structures.
const (
	wireVarint = 0
	wireBytes  = 2
)

// protoTag creates a protobuf field's tag from its number and wire type.
func protoTag(fieldNo, wireType int) []byte {
	return protoVarint(uint64(fieldNo)<<3 | uint64(wireType))
}

// protoVarint encodes an unsigned integer in protobuf's base 128 varint format.
func protoVarint(v uint64) (data []byte) {
	for v >= 0x80 {
		data = append(data, byte(v)|0x80)
		v >>= 7
	}
	return append(data, byte(v))
}

// protoParseVarint reads a varint from the data's beginning, also returning the
// amount of consumed bytes.
func protoParseVarint(data []byte) (v uint64, n int, err error) {
	for n = 0; n < len(data); n++ {
		if n == 10 {
			return 0, 0, fmt.Errorf("varint is too long")
		}

		v |= uint64(data[n]&0x7f) << (7 * n)
		if data[n]&0x80 == 0 {
			return v, n + 1, nil
		}
	}

	return 0, 0, fmt.Errorf("varint is truncated")
}

// protoField appends a length delimited field to some data.
func protoField(data []byte, fieldNo int, value []byte) []byte {
	data = append(data, protoTag(fieldNo, wireBytes)...)
	data = append(data, protoVarint(uint64(len(value)))...)
	return append(data, value...)
}

// protoUint32Field appends a varint field to some data.
func protoUint32Field(data []byte, fieldNo int, value uint32) []byte {
	data = append(data, protoTag(fieldNo, wireVarint)...)
	return append(data, protoVarint(uint64(value))...)
}

// protoWalk iterates over a serialized protobuf message and calls fn for each
// field. Both a field's varint value and its length delimited value are passed;
// only one of them is set, based on the field's wire type.
func protoWalk(data []byte, fn func(fieldNo int, varint uint64, bytes []byte) error) (err error) {
	for len(data) > 0 {
		tag, n, err := protoParseVarint(data)
		if err != nil {
			return err
		}
		data = data[n:]

		fieldNo, wireType := int(tag>>3), int(tag&0x7)
		if fieldNo == 0 {
			return fmt.Errorf("invalid field number 0")
		}

		switch wireType {
		case wireVarint:
			v, n, err := protoParseVarint(data)
			if err != nil {
				return err
			}
			data = data[n:]

			if err := fn(fieldNo, v, nil); err != nil {
				return err
			}

		case wireBytes:
			l, n, err := protoParseVarint(data)
			if err != nil {
				return err
			}
			data = data[n:]

			if uint64(len(data)) < l {
				return fmt.Errorf("length delimited field is truncated")
			}

			if err := fn(fieldNo, 0, data[:l]); err != nil {
				return err
			}
			data = data[l:]

		default:
			return fmt.Errorf("unsupported protobuf wire type %d", wireType)
		}
	}

	return nil
}

// omemoMessage is an OMEMOMessage, the Double Ratchet's header combined with
// the optional ciphertext.
//
// The Double Ratchet Algorithm specification names the header's fields N (msgNo
// resp. n), PN (prevNo resp. pn) and the sender's current ratchet public key
// (dhPub resp. dh_pub).
type omemoMessage struct {
	msgNo      uint32
	prevNo     uint32
	dhPub      []byte
	ciphertext []byte
}

// marshal this OMEMOMessage, optionally including the ciphertext.
//
// The Double Ratchet's CONCAT function requires the header without a
// ciphertext, while both the authentication and the final message require the
// complete structure.
func (msg omemoMessage) marshal(withCiphertext bool) (data []byte, err error) {
	if len(msg.dhPub) != curve25519.PointSize {
		return nil, fmt.Errorf("DH public key MUST be of %d bytes", curve25519.PointSize)
	}

	data = protoUint32Field(data, 1, msg.msgNo)
	data = protoUint32Field(data, 2, msg.prevNo)
	data = protoField(data, 3, msg.dhPub)
	if withCiphertext {
		data = protoField(data, 4, msg.ciphertext)
	}

	return
}

// parseOmemoMessage from a serialized OMEMOMessage.
func parseOmemoMessage(data []byte) (msg omemoMessage, err error) {
	var hasMsgNo, hasPrevNo bool

	err = protoWalk(data, func(fieldNo int, varint uint64, bytes []byte) error {
		switch fieldNo {
		case 1:
			if varint > 0xffffffff {
				return fmt.Errorf("message number exceeds an uint32")
			}
			msg.msgNo, hasMsgNo = uint32(varint), true

		case 2:
			if varint > 0xffffffff {
				return fmt.Errorf("previous chain length exceeds an uint32")
			}
			msg.prevNo, hasPrevNo = uint32(varint), true

		case 3:
			msg.dhPub = append([]byte{}, bytes...)

		case 4:
			msg.ciphertext = append([]byte{}, bytes...)
		}

		// Unknown fields are ignored, as demanded by Protocol Buffers.
		return nil
	})
	if err != nil {
		return
	}

	if !hasMsgNo || !hasPrevNo || msg.dhPub == nil {
		err = fmt.Errorf("OMEMOMessage misses a required field")
		return
	}
	if len(msg.dhPub) != curve25519.PointSize {
		err = fmt.Errorf("DH public key MUST be of %d bytes", curve25519.PointSize)
	}

	return
}

// omemoAuthenticatedMessage is an OMEMOAuthenticatedMessage, a serialized
// OMEMOMessage next to its truncated authentication tag.
type omemoAuthenticatedMessage struct {
	mac []byte

	// message is the serialized OMEMOMessage. Its exact byte sequence is kept
	// because the authentication tag is calculated over it.
	message []byte
}

// marshal this OMEMOAuthenticatedMessage.
func (msg omemoAuthenticatedMessage) marshal() (data []byte, err error) {
	if len(msg.mac) != macSize {
		return nil, fmt.Errorf("authentication tag MUST be of %d bytes", macSize)
	}

	data = protoField(data, 1, msg.mac)
	data = protoField(data, 2, msg.message)
	return
}

// parseOmemoAuthenticatedMessage from a serialized OMEMOAuthenticatedMessage.
func parseOmemoAuthenticatedMessage(data []byte) (msg omemoAuthenticatedMessage, err error) {
	err = protoWalk(data, func(fieldNo int, varint uint64, bytes []byte) error {
		switch fieldNo {
		case 1:
			msg.mac = append([]byte{}, bytes...)
		case 2:
			msg.message = append([]byte{}, bytes...)
		}

		return nil
	})
	if err != nil {
		return
	}

	if msg.mac == nil || msg.message == nil {
		err = fmt.Errorf("OMEMOAuthenticatedMessage misses a required field")
		return
	}
	if len(msg.mac) != macSize {
		err = fmt.Errorf("authentication tag MUST be of %d bytes", macSize)
	}

	return
}
