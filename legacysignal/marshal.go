// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements (de)serialization of a Session's internal state for
// persistence across restarts, mirroring doubleratchet/marshal.go's
// approach: a hand-rolled length-prefixed encoding private to this package,
// unrelated to the wire protocol itself.

package legacysignal

import "fmt"

// MarshalBinary serializes this Session's complete internal state.
func (s *Session) MarshalBinary() ([]byte, error) {
	var data []byte
	optField := func(fieldNo int, value []byte) {
		if value != nil {
			data = protoField(data, fieldNo, value)
		}
	}

	optField(1, s.dhr.rootKey)
	optField(2, s.dhr.dhPub)
	optField(3, s.dhr.dhPriv)
	optField(4, s.dhr.peerDhPub)
	if s.dhr.isActive {
		data = protoUint32Field(data, 5, 1)
	}
	if s.dhr.isInitialized {
		data = protoUint32Field(data, 6, 1)
	}

	optField(7, s.chainKeySend)
	optField(8, s.chainKeyRecv)
	data = protoUint32Field(data, 9, s.sendNo)
	data = protoUint32Field(data, 10, s.recvNo)
	data = protoUint32Field(data, 11, s.prevSendNo)
	optField(12, s.ownIdentity)
	optField(13, s.peerIdentity)

	for _, sk := range s.skipped {
		var b []byte
		b = protoField(b, 1, sk.dhPub)
		b = protoUint32Field(b, 2, sk.msgNo)
		b = protoField(b, 3, sk.keys.cipherKey)
		b = protoField(b, 4, sk.keys.macKey)
		b = protoField(b, 5, sk.keys.iv)
		data = protoField(data, 14, b)
	}

	return data, nil
}

// UnmarshalBinary restores a Session's internal state as serialized by
// MarshalBinary. s MUST be a zero-value Session.
func (s *Session) UnmarshalBinary(data []byte) error {
	dhr := &dhRatchet{}
	var hasRootKey, hasDhPub bool

	err := protoWalk(data, func(fieldNo int, varint uint64, bytes []byte) error {
		switch fieldNo {
		case 1:
			dhr.rootKey = append([]byte{}, bytes...)
			hasRootKey = true
		case 2:
			dhr.dhPub = append([]byte{}, bytes...)
			hasDhPub = true
		case 3:
			dhr.dhPriv = append([]byte{}, bytes...)
		case 4:
			dhr.peerDhPub = append([]byte{}, bytes...)
		case 5:
			dhr.isActive = varint != 0
		case 6:
			dhr.isInitialized = varint != 0
		case 7:
			s.chainKeySend = append([]byte{}, bytes...)
		case 8:
			s.chainKeyRecv = append([]byte{}, bytes...)
		case 9:
			s.sendNo = uint32(varint)
		case 10:
			s.recvNo = uint32(varint)
		case 11:
			s.prevSendNo = uint32(varint)
		case 12:
			s.ownIdentity = append([]byte{}, bytes...)
		case 13:
			s.peerIdentity = append([]byte{}, bytes...)
		case 14:
			var sk skippedKey
			var hasCipher bool
			if err := protoWalk(bytes, func(fn int, v uint64, b []byte) error {
				switch fn {
				case 1:
					sk.dhPub = append([]byte{}, b...)
				case 2:
					sk.msgNo = uint32(v)
				case 3:
					sk.keys.cipherKey = append([]byte{}, b...)
					hasCipher = true
				case 4:
					sk.keys.macKey = append([]byte{}, b...)
				case 5:
					sk.keys.iv = append([]byte{}, b...)
				}
				return nil
			}); err != nil {
				return err
			}
			if !hasCipher {
				return fmt.Errorf("skipped message key entry misses its cipher key")
			}
			s.skipped = append(s.skipped, sk)
		}
		return nil
	})
	if err != nil {
		return err
	}

	if !hasRootKey || !hasDhPub {
		return fmt.Errorf("serialized Session misses required dhRatchet fields")
	}
	s.dhr = dhr
	return nil
}
