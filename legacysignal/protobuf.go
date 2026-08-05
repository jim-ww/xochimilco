// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file hand-encodes/parses the two protobuf messages libsignal's wire
// protocol uses, per its WhisperTextProtocol.proto. Field numbers verified
// against the field numbers actually compiled into Syndace's python-omemo
// "oldmemo" package (nixpkgs python3Packages.oldmemo), which is a real,
// maintained implementation deployed against Conversations/Dino/Gajim in
// production - not against reverse-engineered debug logs, which is how an
// earlier version of this file got WhisperMessage's field numbers wrong
// (counter/previousCounter/ratchetKey were shifted by one field number each,
// a mistake that would have been self-consistent in our own round-trip
// tests while producing wire bytes no real client could parse):
//
//	message WhisperMessage {
//	    required bytes  ratchetKey      = 1;
//	    required uint32 counter         = 2;
//	    required uint32 previousCounter = 3;
//	    required bytes  ciphertext      = 4;
//	}
//
//	message PreKeyWhisperMessage {
//	    optional uint32 preKeyId       = 1;
//	    required bytes  baseKey        = 2;
//	    required bytes  identityKey    = 3;
//	    required bytes  message        = 4;
//	    optional uint32 registrationId = 5;
//	    optional uint32 signedPreKeyId = 6;
//	}
package legacysignal

import "fmt"

const (
	wireVarint = 0
	wireBytes  = 2
)

func protoTag(fieldNo, wireType int) []byte {
	return protoVarint(uint64(fieldNo)<<3 | uint64(wireType))
}

func protoVarint(v uint64) (data []byte) {
	for v >= 0x80 {
		data = append(data, byte(v)|0x80)
		v >>= 7
	}
	return append(data, byte(v))
}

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

func protoField(data []byte, fieldNo int, value []byte) []byte {
	data = append(data, protoTag(fieldNo, wireBytes)...)
	data = append(data, protoVarint(uint64(len(value)))...)
	return append(data, value...)
}

func protoUint32Field(data []byte, fieldNo int, value uint32) []byte {
	data = append(data, protoTag(fieldNo, wireVarint)...)
	return append(data, protoVarint(uint64(value))...)
}

func protoWalk(data []byte, fn func(fieldNo int, varint uint64, bytes []byte) error) error {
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

// whisperMessage is a serialized-once-established-session ratchet message.
type whisperMessage struct {
	counter         uint32
	previousCounter uint32
	ratchetKey      []byte // 33-byte serialized public key
	ciphertext      []byte
}

func (m whisperMessage) marshal() []byte {
	var data []byte
	data = protoField(data, 1, m.ratchetKey)
	data = protoUint32Field(data, 2, m.counter)
	data = protoUint32Field(data, 3, m.previousCounter)
	data = protoField(data, 4, m.ciphertext)
	return data
}

func parseWhisperMessage(data []byte) (m whisperMessage, err error) {
	var hasCounter, hasPrevCounter bool
	err = protoWalk(data, func(fieldNo int, varint uint64, bytes []byte) error {
		switch fieldNo {
		case 1:
			m.ratchetKey = append([]byte{}, bytes...)
		case 2:
			m.counter, hasCounter = uint32(varint), true
		case 3:
			m.previousCounter, hasPrevCounter = uint32(varint), true
		case 4:
			m.ciphertext = append([]byte{}, bytes...)
		}
		return nil
	})
	if err != nil {
		return
	}
	if !hasCounter || !hasPrevCounter || m.ratchetKey == nil || m.ciphertext == nil {
		err = fmt.Errorf("WhisperMessage misses a required field")
	}
	return
}

// preKeyWhisperMessage is the first message sent under a new session,
// bundling the X3DH parameters the recipient needs to complete it.
type preKeyWhisperMessage struct {
	preKeyID       uint32
	baseKey        []byte // 33-byte serialized public key (X3DH ephemeral EK)
	identityKey    []byte // 33-byte serialized public key
	message        []byte // serialized whisperMessage (with its own version byte + MAC)
	registrationID uint32
	signedPreKeyID uint32
}

func (m preKeyWhisperMessage) marshal() []byte {
	var data []byte
	data = protoUint32Field(data, 1, m.preKeyID)
	data = protoField(data, 2, m.baseKey)
	data = protoField(data, 3, m.identityKey)
	data = protoField(data, 4, m.message)
	data = protoUint32Field(data, 5, m.registrationID)
	data = protoUint32Field(data, 6, m.signedPreKeyID)
	return data
}

func parsePreKeyWhisperMessage(data []byte) (m preKeyWhisperMessage, err error) {
	err = protoWalk(data, func(fieldNo int, varint uint64, bytes []byte) error {
		switch fieldNo {
		case 1:
			m.preKeyID = uint32(varint)
		case 2:
			m.baseKey = append([]byte{}, bytes...)
		case 3:
			m.identityKey = append([]byte{}, bytes...)
		case 4:
			m.message = append([]byte{}, bytes...)
		case 5:
			m.registrationID = uint32(varint)
		case 6:
			m.signedPreKeyID = uint32(varint)
		}
		return nil
	})
	if err != nil {
		return
	}
	if m.baseKey == nil || m.identityKey == nil || m.message == nil {
		err = fmt.Errorf("PreKeyWhisperMessage misses a required field")
	}
	return
}
