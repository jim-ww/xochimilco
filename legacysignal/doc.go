// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// Package legacysignal implements the pre-standardization "legacy OMEMO"
// wire protocol (eu.siacs.conversations.axolotl), as actually spoken by
// real clients (Conversations, Dino, Gajim, ChatSecure) - not the
// conceptually-similar but byte-incompatible XEP-0384 (OMEMO 2) profile
// implemented by xochimilco's x3dh/doubleratchet packages.
//
// Legacy OMEMO is built directly on libsignal's original wire format
// (sometimes called "TextSecure v3"): a version byte followed by a
// hand-rolled protobuf encoding of either a WhisperMessage (an established
// session) or a PreKeyWhisperMessage (the first message under a new
// session, bundling the X3DH parameters the recipient needs to complete
// it), with an 8-byte truncated HMAC-SHA-256 MAC computed over both
// parties' identity keys plus the message bytes. Every public key on the
// wire (identity, base, ratchet keys) carries a leading 0x05 "DJB type"
// byte, making them 33 bytes rather than the raw 32.
//
// This package's algorithms and constants were verified against
// github.com/janimo/textsecure/axolotl, a real pure-Go implementation of
// this same wire protocol, rather than reconstructed from memory - the
// HKDF domain separation strings ("WhisperText", "WhisperRatchet",
// "WhisperMessageKeys"), the X3DH DH-chain shape, and the MAC construction
// are all load-bearing for actual interop and were cross-checked there.
//
// The Double Ratchet's core DH-stepping/KDF_RK and KDF_CK algorithms are
// the same canonical construction xochimilco/doubleratchet already
// implements for OMEMO 2 - only the domain-separation strings, message
// framing, and MAC differ - but this package deliberately doesn't share
// code with it: mixing two wire-incompatible protobuf schemas and MAC
// constructions under one implementation invites exactly the kind of
// silent cross-contamination bug this package exists to avoid.
package legacysignal
