// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package xochimilco

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/jim-ww/xochimilco/doubleratchet"
	"github.com/jim-ww/xochimilco/x3dh"
)

func newOmemo2Identity(t *testing.T) (pub ed25519.PublicKey, priv ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return
}

// TestInteropTwomemoGoActivePythonPassive mirrors
// TestInteropOldmemoGoActivePythonPassive for OMEMO 2 (XEP-0384,
// urn:xmpp:omemo:2): Go is the X3DH active party against a bundle
// published by the real python-omemo twomemo backend, then continues the
// established session in the reverse direction. This exercises Go's X3DH
// (Ed25519 identity keys, birational X25519 conversion), the Double
// Ratchet's OMEMOMessage/OMEMOAuthenticatedMessage wire encoding, and the
// two-layer AES-256-CBC payload cipher against a real, independent
// implementation of the same spec.
func TestInteropTwomemoGoActivePythonPassive(t *testing.T) {
	bridge := newPyBridge(t)

	bridge.call(t, map[string]any{"cmd": "new_backend", "id": "bob", "protocol": "twomemo"})
	bundle := bridge.call(t, map[string]any{
		"cmd": "generate_bundle", "id": "bob", "device_id": 1, "num_pre_keys": 5,
	})

	bobIDPub := ed25519.PublicKey(respBytes(t, bundle, "identity_key"))
	bobSpkPub := respBytes(t, bundle, "signed_pre_key")
	bobSpkSig := respBytes(t, bundle, "signed_pre_key_sig")

	preKeys, ok := bundle["pre_keys"].([]any)
	if !ok || len(preKeys) == 0 {
		t.Fatalf("bundle has no pre_keys: %v", bundle)
	}
	firstPreKeyB64 := preKeys[0].(string)
	bobOpkPub := unb64(t, firstPreKeyB64)
	preKeyIDs, ok := bundle["pre_key_ids"].(map[string]any)
	if !ok {
		t.Fatalf("bundle has no pre_key_ids: %v", bundle)
	}
	bobOpkID := int(preKeyIDs[firstPreKeyB64].(float64))
	bobSpkID := int(bundle["signed_pre_key_id"].(float64))

	aliceIDPub, aliceIDPriv := newOmemo2Identity(t)

	sessKey, associatedData, ekPub, err := x3dh.CreateInitialMessage(aliceIDPriv, bobIDPub, bobSpkPub, bobSpkSig, bobOpkPub)
	if err != nil {
		t.Fatalf("CreateInitialMessage (verifying bob's real twomemo SPK signature): %v", err)
	}
	dr, err := doubleratchet.CreateActive(sessKey, associatedData, bobSpkPub)
	if err != nil {
		t.Fatalf("CreateActive: %v", err)
	}

	plaintext := []byte("hello bob, from go's OMEMO 2 stack")
	keyMaterial, ciphertext, err := EncryptPayload(plaintext)
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}
	ekm, err := dr.Encrypt(keyMaterial)
	if err != nil {
		t.Fatalf("dr.Encrypt: %v", err)
	}

	passive := bridge.call(t, map[string]any{
		"cmd": "build_passive_session_raw", "id": "bob", "session": "bob_sess",
		"peer_jid": "alice@example.org", "peer_device_id": 1,
		"ik_b64": b64(aliceIDPub), "ek_b64": b64(ekPub),
		"pk_id": bobOpkID, "spk_id": bobSpkID,
		"ekm_b64":     b64(ekm),
		"content_b64": b64(ciphertext),
	})
	gotPlaintext := respBytes(t, passive, "plaintext_b64")
	if !bytes.Equal(gotPlaintext, plaintext) {
		t.Fatalf("real twomemo decrypted %q, want %q", gotPlaintext, plaintext)
	}

	// Established-session reply, bob (python) -> alice (go).
	reply := []byte("hi alice, from real twomemo")
	encReply := bridge.call(t, map[string]any{
		"cmd": "encrypt", "id": "bob", "session": "bob_sess", "plaintext_b64": b64(reply),
	})

	replyKeyMaterial, err := dr.Decrypt(respBytes(t, encReply, "ekm_b64"))
	if err != nil {
		t.Fatalf("dr.Decrypt: %v", err)
	}
	gotReplyPlaintext, err := DecryptPayload(replyKeyMaterial, respBytes(t, encReply, "content_b64"))
	if err != nil {
		t.Fatalf("DecryptPayload: %v", err)
	}
	if !bytes.Equal(gotReplyPlaintext, reply) {
		t.Fatalf("alice decrypted %q, want %q", gotReplyPlaintext, reply)
	}
}

// TestInteropTwomemoPythonActiveGoPassive is the mirror direction: the real
// python-omemo twomemo backend initiates against a bundle Go published, and
// Go completes the session as the passive party.
func TestInteropTwomemoPythonActiveGoPassive(t *testing.T) {
	bridge := newPyBridge(t)

	bobIDPub, bobIDPriv := newOmemo2Identity(t)
	spkPub, spkPriv, spkSig, err := x3dh.CreateNewSpk(bobIDPriv)
	if err != nil {
		t.Fatalf("CreateNewSpk: %v", err)
	}
	opkPub, opkPriv, err := x3dh.CreateNewOpk()
	if err != nil {
		t.Fatalf("CreateNewOpk: %v", err)
	}
	const bobSpkID, bobOpkID = 1, 7

	bridge.call(t, map[string]any{"cmd": "new_backend", "id": "alice", "protocol": "twomemo"})

	plaintext := []byte("hello bob, from real twomemo (active)")
	active := bridge.call(t, map[string]any{
		"cmd": "build_active_session", "id": "alice", "session": "alice_sess",
		"peer_jid": "bob@example.org", "peer_device_id": 1,
		"peer_bundle": map[string]any{
			"identity_key":       b64(bobIDPub),
			"signed_pre_key":     b64(spkPub),
			"signed_pre_key_sig": b64(spkSig),
			"pre_keys":           []string{b64(opkPub)},
			"signed_pre_key_id":  bobSpkID,
			"pre_key_ids":        map[string]any{b64(opkPub): bobOpkID},
		},
		"plaintext_b64": b64(plaintext),
	})

	aliceIDPub := respBytes(t, active, "ik_b64")
	ekPub := respBytes(t, active, "ek_b64")

	sessKey, associatedData, err := x3dh.ReceiveInitialMessage(bobIDPriv, ed25519.PublicKey(aliceIDPub), spkPriv, opkPriv, ekPub)
	if err != nil {
		t.Fatalf("ReceiveInitialMessage: %v", err)
	}
	dr, err := doubleratchet.CreatePassive(sessKey, associatedData, spkPub, spkPriv)
	if err != nil {
		t.Fatalf("CreatePassive: %v", err)
	}

	keyMaterial, err := dr.Decrypt(respBytes(t, active, "ekm_b64"))
	if err != nil {
		t.Fatalf("dr.Decrypt: %v", err)
	}
	gotPlaintext, err := DecryptPayload(keyMaterial, respBytes(t, active, "content_b64"))
	if err != nil {
		t.Fatalf("DecryptPayload: %v", err)
	}
	if !bytes.Equal(gotPlaintext, plaintext) {
		t.Fatalf("go decrypted %q, want %q", gotPlaintext, plaintext)
	}

	// Established-session reply, bob (go) -> alice (python).
	reply := []byte("hi alice, from go")
	replyKeyMaterial, replyCiphertext, err := EncryptPayload(reply)
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}
	replyEkm, err := dr.Encrypt(replyKeyMaterial)
	if err != nil {
		t.Fatalf("dr.Encrypt: %v", err)
	}

	decReply := bridge.call(t, map[string]any{
		"cmd": "decrypt", "id": "alice", "session": "alice_sess",
		"peer_jid": "bob@example.org", "peer_device_id": 1,
		"ekm_b64": b64(replyEkm), "content_b64": b64(replyCiphertext),
	})
	gotReply := respBytes(t, decReply, "plaintext_b64")
	if !bytes.Equal(gotReply, reply) {
		t.Fatalf("real twomemo decrypted %q, want %q", gotReply, reply)
	}

	lateFromPython(t, bridge, func(msg map[string]any) (string, error) {
		keyMaterial, err := dr.Decrypt(respBytes(t, msg, "ekm_b64"))
		if err != nil {
			return "", err
		}
		plaintext, err := DecryptPayload(keyMaterial, respBytes(t, msg, "content_b64"))
		return string(plaintext), err
	}, func(text string) {
		keyMaterial, ciphertext, err := EncryptPayload([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		ekm, err := dr.Encrypt(keyMaterial)
		if err != nil {
			t.Fatal(err)
		}
		got := bridge.call(t, map[string]any{
			"cmd": "decrypt", "id": "alice", "session": "alice_sess",
			"peer_jid": "bob@example.org", "peer_device_id": 1,
			"ekm_b64": b64(ekm), "content_b64": b64(ciphertext),
		})
		if plaintext := respBytes(t, got, "plaintext_b64"); string(plaintext) != text {
			t.Fatalf("python decrypted %q, want %q", plaintext, text)
		}
	})
}
