// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements a buffer to be used for skipped message keys. The buffer
// maps a sending DH public key and a message number to a message key. As OMEMO
// demands, the amount of cached keys is limited and old keys are discarded on a
// FIFO basis. By doing so, we can guarantee that no MITM can allocate a huge
// buffer of precalculated message keys for non-existing messages.

package doubleratchet

import (
	"crypto/subtle"
	"fmt"
	"slices"
)

// maxSkipKeys is the maximum amount of skipped message keys cached per session.
// OMEMO recommends to keep 1000 of them around.
const maxSkipKeys = 1000

// keyBuffer is used within the DoubleRatchet to cache skipped message keys.
type keyBuffer struct {
	// keys are the cached message keys in insertion order; the oldest key is
	// the first element.
	keys []*keyBufferElement
}

// keyBufferElement is a cached message key next to its identifying pair of the
// sender's DH public key and the message number.
type keyBufferElement struct {
	dhPub  []byte
	msgNo  uint32
	msgKey []byte
}

// newKeyBuffer to be used within the DoubleRatchet.
func newKeyBuffer() *keyBuffer {
	return &keyBuffer{}
}

// elementFind searches for a keyBufferElement in the buffer. If no such element
// is found, nil will be returned.
func (kb *keyBuffer) elementFind(dhPub []byte, msgNo uint32) (kbe *keyBufferElement) {
	for _, e := range kb.keys {
		if e.msgNo == msgNo && subtle.ConstantTimeCompare(dhPub, e.dhPub) == 1 {
			return e
		}
	}

	return nil
}

// find a message key for a sender's DH public key and the message number.
func (kb *keyBuffer) find(dhPub []byte, msgNo uint32) (msgKey []byte, err error) {
	kbe := kb.elementFind(dhPub, msgNo)
	if kbe == nil {
		return nil, fmt.Errorf("no message key is cached for this message")
	}

	return kbe.msgKey, nil
}

// remove a message key, which must decrypt only one message.
func (kb *keyBuffer) remove(dhPub []byte, msgNo uint32) {
	kb.keys = slices.DeleteFunc(kb.keys, func(e *keyBufferElement) bool {
		return e.msgNo == msgNo && subtle.ConstantTimeCompare(dhPub, e.dhPub) == 1
	})
}

// insert a message key for its sender's DH public key and message number.
//
// If the buffer is full, the oldest message key will be discarded.
func (kb *keyBuffer) insert(dhPub []byte, msgNo uint32, msgKey []byte) {
	if kbe := kb.elementFind(dhPub, msgNo); kbe != nil {
		kbe.msgKey = msgKey
		return
	}

	kb.keys = append(kb.keys, &keyBufferElement{
		dhPub:  dhPub,
		msgNo:  msgNo,
		msgKey: msgKey,
	})

	if len(kb.keys) > maxSkipKeys {
		kb.keys = kb.keys[len(kb.keys)-maxSkipKeys:]
	}
}
