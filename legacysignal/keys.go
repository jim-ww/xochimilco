// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package legacysignal

import "fmt"

// djbType is the "DJB type" byte libsignal prefixes every Curve25519 public
// key with on the wire (in both PEP bundles and ratchet-message protobufs),
// making them 33 bytes rather than the raw 32. Confirmed against a real
// captured eu.siacs.conversations.axolotl bundle: identityKey values are 44
// base64 characters with no padding, which only decodes evenly to 33 bytes.
const djbType = 0x05

// serializeKey prefixes a raw 32-byte Curve25519 public key with djbType,
// as every public key field in this wire protocol requires.
func serializeKey(pub []byte) []byte {
	out := make([]byte, 0, 33)
	out = append(out, djbType)
	return append(out, pub...)
}

// parseKey strips and validates the djbType prefix, recovering the raw
// 32-byte Curve25519 public key.
func parseKey(b []byte) ([]byte, error) {
	if len(b) != 33 {
		return nil, fmt.Errorf("serialized public key MUST be of 33 bytes, got %d", len(b))
	}
	if b[0] != djbType {
		return nil, fmt.Errorf("unsupported public key type byte 0x%02x", b[0])
	}
	return b[1:], nil
}
