// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package xochimilco

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	"github.com/jim-ww/xochimilco/legacysignal"
)

func newLegacyIdentity(t *testing.T) (pub, priv []byte) {
	t.Helper()
	p, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return p.PublicKey().Bytes(), p.Bytes()
}

// TestInteropOldmemoGoActivePythonPassive builds a full legacy OMEMO (v1,
// eu.siacs.conversations.axolotl) session where Go is the active party
// (X3DH initiator, sending the first/prekey message) and the real
// python-omemo oldmemo backend is the passive party (X3DH responder). This
// exercises, against a real independent implementation: Go's bundle
// consumption and XEdDSA signature verification of a real signed prekey,
// X3DH computation, the legacysignal wire encoding of a PreKeyWhisperMessage
// (protobuf field numbers, version byte, MAC), and the AES-128-GCM payload
// cipher - then the reverse direction on an established session.
func TestInteropOldmemoGoActivePythonPassive(t *testing.T) {
	bridge := newPyBridge(t)

	bridge.call(t, map[string]any{"cmd": "new_backend", "id": "bob", "protocol": "oldmemo"})
	bundle := bridge.call(t, map[string]any{
		"cmd": "generate_bundle", "id": "bob", "device_id": 1, "num_pre_keys": 5,
	})

	bobIDPub := unframe33(t, respBytes(t, bundle, "identity_key"))
	bobSpkPub := unframe33(t, respBytes(t, bundle, "signed_pre_key"))
	bobSpkSig := respBytes(t, bundle, "signed_pre_key_sig")
	bobSpkID := int(bundle["signed_pre_key_id"].(float64))

	preKeys, ok := bundle["pre_keys"].([]any)
	if !ok || len(preKeys) == 0 {
		t.Fatalf("bundle has no pre_keys: %v", bundle)
	}
	firstPreKeyB64 := preKeys[0].(string)
	bobOpkPub := unframe33(t, unb64(t, firstPreKeyB64))
	preKeyIDs, ok := bundle["pre_key_ids"].(map[string]any)
	if !ok {
		t.Fatalf("bundle has no pre_key_ids: %v", bundle)
	}
	bobOpkID := int(preKeyIDs[firstPreKeyB64].(float64))

	_, aliceIDPriv := newLegacyIdentity(t)

	aliceSess, ekPub, err := legacysignal.CreateInitialMessage(aliceIDPriv, bobIDPub, bobSpkPub, bobSpkSig, bobOpkPub)
	if err != nil {
		t.Fatalf("CreateInitialMessage (verifying bob's real oldmemo SPK signature): %v", err)
	}
	alice, err := legacysignal.NewActiveSession(aliceIDPriv, bobIDPub, aliceSess)
	if err != nil {
		t.Fatalf("NewActiveSession: %v", err)
	}

	plaintext := []byte("hello bob, from go's legacy OMEMO stack")
	keyMaterial, iv, ciphertext, err := EncryptPayloadV1(plaintext)
	if err != nil {
		t.Fatalf("EncryptPayloadV1: %v", err)
	}

	firstMsg, err := legacysignal.EncryptPreKeyWhisperMessage(alice, keyMaterial, ekPub, uint32(bobOpkID), uint32(bobSpkID), 1)
	if err != nil {
		t.Fatalf("EncryptPreKeyWhisperMessage: %v", err)
	}

	passive := bridge.call(t, map[string]any{
		"cmd": "build_passive_session", "id": "bob", "session": "bob_sess",
		"peer_jid": "alice@example.org", "peer_device_id": 1,
		"key_exchange_b64": b64(firstMsg),
		"content_b64":       b64(ciphertext),
		"iv_b64":            b64(iv),
	})
	gotPlaintext := respBytes(t, passive, "plaintext_b64")
	if !bytes.Equal(gotPlaintext, plaintext) {
		t.Fatalf("real oldmemo decrypted %q, want %q", gotPlaintext, plaintext)
	}

	// Established-session reply, bob (python) -> alice (go).
	reply := []byte("hi alice, from real oldmemo")
	encReply := bridge.call(t, map[string]any{
		"cmd": "encrypt", "id": "bob", "session": "bob_sess", "plaintext_b64": b64(reply),
	})

	replyKeyMaterial, err := alice.DecryptWhisperMessage(respBytes(t, encReply, "ekm_b64"))
	if err != nil {
		t.Fatalf("alice.DecryptWhisperMessage: %v", err)
	}
	gotReplyPlaintext, err := DecryptPayloadV1(
		replyKeyMaterial,
		respBytes(t, encReply, "iv_b64"),
		respBytes(t, encReply, "content_b64"),
	)
	if err != nil {
		t.Fatalf("DecryptPayloadV1: %v", err)
	}
	if !bytes.Equal(gotReplyPlaintext, reply) {
		t.Fatalf("alice decrypted %q, want %q", gotReplyPlaintext, reply)
	}
}

// TestInteropOldmemoPythonActiveGoPassive is the mirror of
// TestInteropOldmemoGoActivePythonPassive: the real python-omemo oldmemo
// backend initiates (X3DH active party) against a bundle Go published, and
// Go receives and completes the session as the passive party - exercising
// Go's own XEdDSA signing (verified by real oldmemo code) and
// legacysignal.ParsePreKeyMessage/ReceiveInitialMessage/NewPassiveSession
// against real wire bytes Go did not produce itself.
func TestInteropOldmemoPythonActiveGoPassive(t *testing.T) {
	bridge := newPyBridge(t)

	bobIDPub, bobIDPriv := newLegacyIdentity(t)
	spkPub, spkPriv, spkSig, err := legacysignal.CreateNewSpk(bobIDPriv)
	if err != nil {
		t.Fatalf("CreateNewSpk: %v", err)
	}
	opkPub, opkPriv, err := legacysignal.CreateNewOpk()
	if err != nil {
		t.Fatalf("CreateNewOpk: %v", err)
	}
	const bobSpkID, bobOpkID = 1, 7

	bridge.call(t, map[string]any{"cmd": "new_backend", "id": "alice", "protocol": "oldmemo"})

	plaintext := []byte("hello bob, from real oldmemo (active)")
	active := bridge.call(t, map[string]any{
		"cmd": "build_active_session", "id": "alice", "session": "alice_sess",
		"peer_jid": "bob@example.org", "peer_device_id": 1,
		"peer_bundle": map[string]any{
			"identity_key":       b64(frame33(bobIDPub)),
			"signed_pre_key":     b64(frame33(spkPub)),
			"signed_pre_key_sig": b64(spkSig),
			"pre_keys":           []string{b64(frame33(opkPub))},
			"signed_pre_key_id":  bobSpkID,
			"pre_key_ids":        map[string]any{b64(frame33(opkPub)): bobOpkID},
		},
		"plaintext_b64": b64(plaintext),
	})

	pkm, err := legacysignal.ParsePreKeyMessage(respBytes(t, active, "key_exchange_b64"))
	if err != nil {
		t.Fatalf("ParsePreKeyMessage on real oldmemo's prekey message: %v", err)
	}
	if pkm.SignedPreKeyID != bobSpkID || pkm.PreKeyID != bobOpkID {
		t.Fatalf("PreKeyMessage ids = (spk %d, pk %d), want (%d, %d)", pkm.SignedPreKeyID, pkm.PreKeyID, bobSpkID, bobOpkID)
	}

	bobSess, err := legacysignal.ReceiveInitialMessage(bobIDPriv, pkm.IdentityKey, spkPub, spkPriv, opkPriv, pkm.BaseKey)
	if err != nil {
		t.Fatalf("ReceiveInitialMessage: %v", err)
	}
	bob, err := legacysignal.NewPassiveSession(bobIDPriv, pkm.IdentityKey, bobSess)
	if err != nil {
		t.Fatalf("NewPassiveSession: %v", err)
	}

	keyMaterial, err := bob.DecryptWhisperMessage(pkm.Message)
	if err != nil {
		t.Fatalf("bob.DecryptWhisperMessage: %v", err)
	}
	gotPlaintext, err := DecryptPayloadV1(keyMaterial, respBytes(t, active, "iv_b64"), respBytes(t, active, "content_b64"))
	if err != nil {
		t.Fatalf("DecryptPayloadV1: %v", err)
	}
	if !bytes.Equal(gotPlaintext, plaintext) {
		t.Fatalf("go decrypted %q, want %q", gotPlaintext, plaintext)
	}

	// Established-session reply, bob (go) -> alice (python).
	reply := []byte("hi alice, from go")
	replyKeyMaterial, replyIV, replyCiphertext, err := EncryptPayloadV1(reply)
	if err != nil {
		t.Fatalf("EncryptPayloadV1: %v", err)
	}
	replyWire, err := bob.EncryptWhisperMessage(replyKeyMaterial)
	if err != nil {
		t.Fatalf("bob.EncryptWhisperMessage: %v", err)
	}

	decReply := bridge.call(t, map[string]any{
		"cmd": "decrypt", "id": "alice", "session": "alice_sess",
		"peer_jid": "bob@example.org", "peer_device_id": 1,
		"ekm_b64": b64(replyWire), "iv_b64": b64(replyIV), "content_b64": b64(replyCiphertext),
	})
	gotReply := respBytes(t, decReply, "plaintext_b64")
	if !bytes.Equal(gotReply, reply) {
		t.Fatalf("real oldmemo decrypted %q, want %q", gotReply, reply)
	}

	lateFromPython(t, bridge, func(msg map[string]any) (string, error) {
		keyMaterial, err := bob.DecryptWhisperMessage(respBytes(t, msg, "ekm_b64"))
		if err != nil {
			return "", err
		}
		plaintext, err := DecryptPayloadV1(keyMaterial, respBytes(t, msg, "iv_b64"), respBytes(t, msg, "content_b64"))
		return string(plaintext), err
	}, func(text string) {
		keyMaterial, iv, ciphertext, err := EncryptPayloadV1([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		ekm, err := bob.EncryptWhisperMessage(keyMaterial)
		if err != nil {
			t.Fatal(err)
		}
		got := bridge.call(t, map[string]any{
			"cmd": "decrypt", "id": "alice", "session": "alice_sess",
			"peer_jid": "bob@example.org", "peer_device_id": 1,
			"ekm_b64": b64(ekm), "iv_b64": b64(iv), "content_b64": b64(ciphertext),
		})
		if plaintext := respBytes(t, got, "plaintext_b64"); string(plaintext) != text {
			t.Fatalf("python decrypted %q, want %q", plaintext, text)
		}
	})
}
