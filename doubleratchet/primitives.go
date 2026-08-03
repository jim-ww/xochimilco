// SPDX-FileCopyrightText: 2021 Alvar Penning
// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file implements the external functions required by the Double Ratchet
// specification, listed in section 3.1 and 5.2. The algorithms and constants
// are those defined by OMEMO, XEP-0384: Curve25519 as the elliptic curve,
// SHA-256 as the hash function and AES-256-CBC with a truncated HMAC-SHA-256 as
// the authenticated encryption.

package doubleratchet

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"

	"github.com/jim-ww/xochimilco/internal/pkcs7"
)

const (
	x25519PrivateKeySize = 32
)

// dhKeyPair generates a new Elliptic Curve Diffie-Hellman key pair based on
// Curve25519, RFC 7748.
//
// The Double Ratchet Algorithm specification names this function GENERATE_DH.
func dhKeyPair() (pubKey, privKey []byte, err error) {
	curve := ecdh.X25519()
	privateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	return privateKey.PublicKey().Bytes(), privateKey.Bytes(), nil
}

// dh calculates an Elliptic Curve Diffie-Hellman shared secret between a
// private key and another peer's public key based on Curve25519, RFC 7748.
//
// The Double Ratchet Algorithm specification names this function DH.
func dh(privKey, pubKey []byte) (sharedSec []byte, err error) {
	curve := ecdh.X25519()
	if len(privKey) != x25519PrivateKeySize {
		return nil, fmt.Errorf("private key MUST be of %d bytes", x25519PrivateKeySize)
	} else if len(pubKey) != 32 {
		return nil, fmt.Errorf("public key MUST be of 32 bytes")
	}

	privateKey, err := curve.NewPrivateKey(privKey)
	if err != nil {
		return nil, err
	}

	publicKey, err := curve.NewPublicKey(pubKey)
	if err != nil {
		return nil, err
	}

	return privateKey.ECDH(publicKey)
}

// chainKdf returns a pair (32-byte chain key, 32-byte message key) as the
// output of applying a KDF keyed by a 32-byte chain key to some constant.
//
// Internally an HMAC with SHA-256 is used to derive the two keys from the
// previous chain key. As demanded by OMEMO, the single byte constant 0x01
// produces the message key and 0x02 the next chain key.
//
// The Double Ratchet Algorithm specification names this function KDF_CK.
func chainKdf(ckIn []byte) (ckOut, msgKey []byte, err error) {
	if len(ckIn) != 32 {
		return nil, nil, fmt.Errorf("input chain key MUST be of 32 bytes")
	}

	for _, kdfStep := range []struct {
		constant byte
		key      *[]byte
	}{{0x01, &msgKey}, {0x02, &ckOut}} {
		mac := hmac.New(sha256.New, ckIn)
		if _, err = mac.Write([]byte{kdfStep.constant}); err != nil {
			return
		}
		*kdfStep.key = mac.Sum(nil)
	}

	return
}

// rootKdf returns a pair (32-byte root key, 32-byte chain key) as the output of
// applying a KDF keyed by a 32-byte root key to a Diffie-Hellman output.
//
// Internally an HKDF with SHA-256 is used, using dh as the secret, rkIn as the
// salt and OMEMO's "OMEMO Root Chain" as the info.
//
// The Double Ratchet Algorithm specification names this function KDF_RK.
func rootKdf(rkIn, dh []byte) (rkOut, ck []byte, err error) {
	if len(rkIn) != 32 {
		return nil, nil, fmt.Errorf("input chain key MUST be of 32 bytes")
	}

	keyMaterial, err := hkdf.Key(sha256.New, dh, rkIn, rootChainInfo, 64)
	if err != nil {
		return nil, nil, err
	}

	rkOut = keyMaterial[:32]
	ck = keyMaterial[32:]
	return
}

// encryptParams is a helper function for encrypt and decrypt by deriving the
// encryption key, authentication key and IV from a message key.
//
// Because of those parameter's origin, the message key, they are necessary for
// both encryption and decryption. As demanded by OMEMO, an HKDF based on
// SHA-256 generates 80 bytes from the message key, 256 zero-bits as the salt
// and "OMEMO Message Key Material" as the info. Those 80 bytes are divided into
// a 32-byte encryption key, a 32-byte authentication key and a 16-byte IV.
func encryptParams(msgKey []byte) (encKey, authKey, iv []byte, err error) {
	if len(msgKey) != 32 {
		err = fmt.Errorf("message key MUST be of 32 bytes")
		return
	}

	keyMaterial, err := hkdf.Key(sha256.New, msgKey, bytes.Repeat([]byte{0x00}, sha256.Size), msgKeyMaterialInfo, 80)
	if err != nil {
		return nil, nil, nil, err
	}

	encKey = keyMaterial[:32]
	authKey = keyMaterial[32:64]
	iv = keyMaterial[64:80]
	return
}

// authenticate calculates the truncated HMAC-SHA-256 over the associated data
// concatenated with a serialized OMEMOMessage, as OMEMO demands.
func authenticate(authKey, associatedData, omemoMsg []byte) (tag []byte, err error) {
	mac := hmac.New(sha256.New, authKey)
	if _, err = mac.Write(associatedData); err != nil {
		return
	}
	if _, err = mac.Write(omemoMsg); err != nil {
		return
	}

	return mac.Sum(nil)[:macSize], nil
}

// encrypt returns the AEAD encryption of plaintext with a message key, packed
// into an OMEMOAuthenticatedMessage. The associated data is authenticated but
// is not included in the ciphertext.
//
// First, a triple of an encryption key, an authentication key and an IV will be
// generated by the encryptParams function. Based on this parameters, the PKCS#7
// padded plaintext will be encrypted with AES256 in the CBC mode. Second, the
// ciphertext is placed within the header's OMEMOMessage, which is serialized
// and, prefixed by the associated data, fed into a SHA-256 HMAC with the
// authentication key. Finally, both the serialized OMEMOMessage and the
// truncated HMAC are packed into an OMEMOAuthenticatedMessage.
//
// The Double Ratchet Algorithm specification names this function ENCRYPT.
func encrypt(msgKey []byte, header omemoMessage, plaintext, associatedData []byte) (data []byte, err error) {
	encKey, authKey, iv, err := encryptParams(msgKey)
	if err != nil {
		return
	}

	padded, err := pkcs7.Pad(plaintext, aes.BlockSize)
	if err != nil {
		return
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return
	}

	header.ciphertext = make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(header.ciphertext, padded)

	// The OMEMOMessage MUST be serialized exactly once; both the authentication
	// and the resulting message use this byte sequence.
	omemoMsg, err := header.marshal(true)
	if err != nil {
		return
	}

	tag, err := authenticate(authKey, associatedData, omemoMsg)
	if err != nil {
		return
	}

	return omemoAuthenticatedMessage{mac: tag, message: omemoMsg}.marshal()
}

// decrypt returns the AEAD decryption of an OMEMOAuthenticatedMessage with a
// message key. The header is the already parsed OMEMOMessage carried within.
//
// This function does the same as encrypt, just in reverse. Due to the same
// message key and associated data, the same keys will be generated. Thus, the
// same HMAC can be calculated and compared before performing the AES256
// decryption.
//
// The Double Ratchet Algorithm specification names this function DECRYPT.
func decrypt(msgKey []byte, authMsg omemoAuthenticatedMessage, header omemoMessage, associatedData []byte) (plaintext []byte, err error) {
	encKey, authKey, iv, err := encryptParams(msgKey)
	if err != nil {
		return
	}

	tag, err := authenticate(authKey, associatedData, authMsg.message)
	if err != nil {
		return
	}
	if !hmac.Equal(authMsg.mac, tag) {
		return nil, fmt.Errorf("HMAC differs")
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return
	}

	if len(header.ciphertext) == 0 || len(header.ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ciphertext is not aligned to block size")
	}

	padded := make([]byte, len(header.ciphertext))
	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(padded, header.ciphertext)

	return pkcs7.Unpad(padded, aes.BlockSize)
}
