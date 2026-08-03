# Xochimilco

[![Go Reference](https://pkg.go.dev/badge/github.com/oxzi/xochimilco.svg)](https://pkg.go.dev/github.com/oxzi/xochimilco)
[![Go](https://github.com/oxzi/xochimilco/actions/workflows/go.yml/badge.svg)](https://github.com/oxzi/xochimilco/actions/workflows/go.yml)
[![REUSE status](https://api.reuse.software/badge/github.com/oxzi/xochimilco)](https://api.reuse.software/info/github.com/oxzi/xochimilco)

An implementation of the [Signal Protocols][signal-docs] [X3DH][signal-x3dh] and [Double Ratchet][signal-double-ratchet], parametrized as specified by OMEMO, [XEP-0384][xep-0384].
Plus a simple straightforward usable E2E encryption library build on top, named Xochimilco.

The cryptographic primitives, constants and wire formats of both the key agreement and the ratchet follow the OMEMO profile:

- X3DH over Curve25519 with SHA-256, the `"OMEMO X3DH"` info string, Ed25519 identity keys and a mandatory one-time prekey.
- The Double Ratchet with the `"OMEMO Root Chain"` resp. `"OMEMO Message Key Material"` HKDF infos, the `0x01`/`0x02` chain key constants, AES-256-CBC with a 16 byte truncated HMAC-SHA-256 and `OMEMOMessage`/`OMEMOAuthenticatedMessage` Protocol Buffers.
- Payloads are encrypted with a fresh random key, derived by the `"OMEMO Payload"` HKDF info; only this key and the payload's authentication tag are sent through the ratchet.

Everything above the cryptography stays out of scope, as before.
Xochimilco is not an XMPP library: it neither speaks the `urn:xmpp:omemo:2` namespace nor handles PEP bundles, device lists or trust management.
Its own compact message framing carries the very same key material an OMEMO bundle resp. an `OMEMOKeyExchange` would.

For both implementation details and examples, take a look at the [documentation][go-doc].

Some background, the [lake Xochimilco][wiki-xochimilco] seems to be the last native habitat for the [axolotl][wiki-axolotl].
This salamander, also called _Mexican walking fish_, has incredibly self healing abilities.
For this reason, the Double Ratchet algorithm was initially named after this animal.

[go-doc]: https://pkg.go.dev/github.com/oxzi/xochimilco
[signal-docs]: https://signal.org/docs/
[signal-x3dh]: https://signal.org/docs/specifications/x3dh/
[xep-0384]: https://xmpp.org/extensions/xep-0384.html
[signal-double-ratchet]: https://signal.org/docs/specifications/doubleratchet/
[wiki-axolotl]: https://en.wikipedia.org/wiki/Axolotl
[wiki-xochimilco]: https://en.wikipedia.org/wiki/Lake_Xochimilco
