// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// Package xochimilco provides an usable API for end-to-end encrypted
// communication based on the "Signal Protocol".
//
// The "Signal Protocol" refers to the Extended Triple Diffie-Hellman (X3DH) key
// agreement protocol paired with the Double Ratchet algorithm. Both are
// implemented and exposed in this repository's subdirectories, parametrized as
// specified by OMEMO, XEP-0384[0]. For implementation details please refer
// there.
//
// Following OMEMO, a message's payload is encrypted with a fresh random key,
// AES-256-CBC with a truncated HMAC-SHA-256. Only this key next to the
// payload's authentication tag is passed through the Double Ratchet.
//
// Everything above the cryptography is out of this package's scope. Thus, this
// is no XMPP library; neither the urn:xmpp:omemo:2 namespace nor PEP bundles,
// device lists or trust management are implemented. Xochimilco's own message
// framing carries the same key material as an OMEMO bundle resp. an
// OMEMOKeyExchange would.
//
// 	[0] https://xmpp.org/extensions/xep-0384.html
//
// This package is based on Alvar Penning's xochimilco[1], which implements the
// Signal Protocols with their own parameters.
//
// 	[1] https://github.com/oxzi/xochimilco
package xochimilco
