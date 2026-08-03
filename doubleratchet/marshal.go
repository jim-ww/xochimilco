// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements (de)serialization of a DoubleRatchet's internal state so
// that a caller can persist an established session across restarts. The wire
// format is internal to this package and not part of the OMEMO protocol; it
// reuses the same hand-rolled Protocol Buffers helpers as omemo_message.go
// purely as a convenient, dependency-free length-prefixed encoding.
//
// A field is omitted entirely when its value is the zero value (nil slice /
// false), so that a round trip preserves the distinction between "not yet
// set" and "set to an empty value" - this matters for e.g. chainKeySend/
// chainKeyRecv, which are nil until the first ratchet step and drive whether
// Encrypt performs an initial DH step.

package doubleratchet

import "fmt"

// MarshalBinary serializes this DoubleRatchet's complete internal state.
func (dr *DoubleRatchet) MarshalBinary() (data []byte, err error) {
	optField := func(fieldNo int, value []byte) {
		if value != nil {
			data = protoField(data, fieldNo, value)
		}
	}

	optField(1, dr.associatedData)

	optField(2, dr.dhr.rootKey)
	optField(3, dr.dhr.dhPub)
	optField(4, dr.dhr.dhPriv)
	optField(5, dr.dhr.peerDhPub)
	if dr.dhr.isActive {
		data = protoUint32Field(data, 6, 1)
	}
	if dr.dhr.isInitialized {
		data = protoUint32Field(data, 7, 1)
	}

	optField(8, dr.peerDhPub)
	optField(9, dr.chainKeySend)
	optField(10, dr.chainKeyRecv)

	data = protoUint32Field(data, 11, dr.sendNo)
	data = protoUint32Field(data, 12, dr.recvNo)
	data = protoUint32Field(data, 13, dr.prevSendNo)

	for _, e := range dr.msgKeyBuffer.keys {
		var kbe []byte
		kbe = protoField(kbe, 1, e.dhPub)
		kbe = protoUint32Field(kbe, 2, e.msgNo)
		kbe = protoField(kbe, 3, e.msgKey)
		data = protoField(data, 14, kbe)
	}

	return data, nil
}

// UnmarshalBinary restores a DoubleRatchet's internal state as serialized by
// MarshalBinary. dr MUST be a zero-value DoubleRatchet.
func (dr *DoubleRatchet) UnmarshalBinary(data []byte) (err error) {
	dhr := &dhRatchet{}
	kb := newKeyBuffer()

	var hasRootKey, hasDhPub bool

	err = protoWalk(data, func(fieldNo int, varint uint64, bytes []byte) error {
		switch fieldNo {
		case 1:
			dr.associatedData = append([]byte{}, bytes...)

		case 2:
			dhr.rootKey = append([]byte{}, bytes...)
			hasRootKey = true
		case 3:
			dhr.dhPub = append([]byte{}, bytes...)
			hasDhPub = true
		case 4:
			dhr.dhPriv = append([]byte{}, bytes...)
		case 5:
			dhr.peerDhPub = append([]byte{}, bytes...)
		case 6:
			dhr.isActive = varint != 0
		case 7:
			dhr.isInitialized = varint != 0

		case 8:
			dr.peerDhPub = append([]byte{}, bytes...)
		case 9:
			dr.chainKeySend = append([]byte{}, bytes...)
		case 10:
			dr.chainKeyRecv = append([]byte{}, bytes...)

		case 11:
			dr.sendNo = uint32(varint)
		case 12:
			dr.recvNo = uint32(varint)
		case 13:
			dr.prevSendNo = uint32(varint)

		case 14:
			var e keyBufferElement
			if err := protoWalk(bytes, func(fn int, v uint64, b []byte) error {
				switch fn {
				case 1:
					e.dhPub = append([]byte{}, b...)
				case 2:
					e.msgNo = uint32(v)
				case 3:
					e.msgKey = append([]byte{}, b...)
				}
				return nil
			}); err != nil {
				return fmt.Errorf("skipped message key entry: %w", err)
			}
			kb.keys = append(kb.keys, &e)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if !hasRootKey || !hasDhPub {
		return fmt.Errorf("DoubleRatchet state misses a required field")
	}

	dr.dhr = dhr
	dr.msgKeyBuffer = kb
	return nil
}
