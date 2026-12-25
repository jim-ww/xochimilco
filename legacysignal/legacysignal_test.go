// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

package legacysignal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func newIdentity(t *testing.T) (pub, priv []byte) {
	t.Helper()
	p, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return p.PublicKey().Bytes(), p.Bytes()
}

// establish sets up a full Alice-initiates-to-Bob session, returning both
// sides' ready Sessions plus Alice's first (PreKey) message.
func establish(t *testing.T) (alice, bob *Session, firstMsg []byte) {
	t.Helper()

	aliceIDPub, aliceIDPriv := newIdentity(t)
	bobIDPub, bobIDPriv := newIdentity(t)

	spkPub, spkPriv, spkSig, err := CreateNewSpk(bobIDPriv)
	if err != nil {
		t.Fatalf("CreateNewSpk: %v", err)
	}
	opkPub, opkPriv, err := CreateNewOpk()
	if err != nil {
		t.Fatalf("CreateNewOpk: %v", err)
	}

	aliceSess, ekPub, err := CreateInitialMessage(aliceIDPriv, bobIDPub, spkPub, spkSig, opkPub)
	if err != nil {
		t.Fatalf("CreateInitialMessage: %v", err)
	}
	alice, err = NewActiveSession(aliceIDPriv, bobIDPub, aliceSess)
	if err != nil {
		t.Fatalf("NewActiveSession: %v", err)
	}

	plaintext := []byte("hello bob")
	firstMsg, err = EncryptPreKeyWhisperMessage(alice, plaintext, ekPub, 1, 1, 42)
	if err != nil {
		t.Fatalf("EncryptPreKeyWhisperMessage: %v", err)
	}

	pkwm, err := decodePreKeyWhisperMessage(firstMsg)
	if err != nil {
		t.Fatalf("decodePreKeyWhisperMessage: %v", err)
	}
	gotEkPub, err := parseKey(pkwm.baseKey)
	if err != nil {
		t.Fatalf("parseKey(baseKey): %v", err)
	}
	if !bytes.Equal(gotEkPub, ekPub) {
		t.Fatalf("baseKey round-trip mismatch")
	}
	gotAliceIDPub, err := parseKey(pkwm.identityKey)
	if err != nil {
		t.Fatalf("parseKey(identityKey): %v", err)
	}
	if !bytes.Equal(gotAliceIDPub, aliceIDPub) {
		t.Fatalf("identityKey round-trip mismatch")
	}
	if pkwm.signedPreKeyID != 1 || pkwm.registrationID != 42 {
		t.Fatalf("PreKeyWhisperMessage metadata mismatch: %+v", pkwm)
	}

	bobSess, err := ReceiveInitialMessage(bobIDPriv, aliceIDPub, spkPub, spkPriv, opkPriv, gotEkPub)
	if err != nil {
		t.Fatalf("ReceiveInitialMessage: %v", err)
	}
	bob, err = NewPassiveSession(bobIDPriv, aliceIDPub, bobSess)
	if err != nil {
		t.Fatalf("NewPassiveSession: %v", err)
	}

	pt, err := bob.DecryptWhisperMessage(pkwm.message)
	if err != nil {
		t.Fatalf("Bob decrypting Alice's first message: %v", err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Fatalf("plaintext = %q, want %q", pt, plaintext)
	}

	return alice, bob, firstMsg
}

func TestEstablishAndFirstMessage(t *testing.T) {
	establish(t)
}

func TestReplyOnEstablishedSession(t *testing.T) {
	alice, bob, _ := establish(t)

	reply := []byte("hi alice")
	ct, err := bob.EncryptWhisperMessage(reply)
	if err != nil {
		t.Fatalf("Bob EncryptWhisperMessage: %v", err)
	}
	pt, err := alice.DecryptWhisperMessage(ct)
	if err != nil {
		t.Fatalf("Alice decrypting Bob's reply: %v", err)
	}
	if !bytes.Equal(pt, reply) {
		t.Fatalf("plaintext = %q, want %q", pt, reply)
	}

	// A second message from Alice reuses the established chain.
	second := []byte("second message")
	ct2, err := alice.EncryptWhisperMessage(second)
	if err != nil {
		t.Fatalf("Alice EncryptWhisperMessage (second): %v", err)
	}
	pt2, err := bob.DecryptWhisperMessage(ct2)
	if err != nil {
		t.Fatalf("Bob decrypting Alice's second message: %v", err)
	}
	if !bytes.Equal(pt2, second) {
		t.Fatalf("plaintext = %q, want %q", pt2, second)
	}
}

func TestOutOfOrderDelivery(t *testing.T) {
	alice, bob, _ := establish(t)

	// Prime a receiving chain on alice's side first via one bob->alice message.
	primer, err := bob.EncryptWhisperMessage([]byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.DecryptWhisperMessage(primer); err != nil {
		t.Fatal(err)
	}

	var msgs [][]byte
	var texts [][]byte
	for i := range 3 {
		text := []byte{byte('a' + i)}
		ct, err := bob.EncryptWhisperMessage(text)
		if err != nil {
			t.Fatalf("encrypt %d: %v", i, err)
		}
		msgs = append(msgs, ct)
		texts = append(texts, text)
	}

	// Deliver out of order: 2, 0, 1.
	for _, i := range []int{2, 0, 1} {
		pt, err := alice.DecryptWhisperMessage(msgs[i])
		if err != nil {
			t.Fatalf("decrypt out-of-order msg %d: %v", i, err)
		}
		if !bytes.Equal(pt, texts[i]) {
			t.Fatalf("msg %d plaintext = %q, want %q", i, pt, texts[i])
		}
	}
}

func TestSessionMarshalRoundTrip(t *testing.T) {
	alice, bob, _ := establish(t)

	data, err := bob.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	restored := &Session{}
	if err := restored.UnmarshalBinary(data); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}

	reply := []byte("after restore")
	ct, err := alice.EncryptWhisperMessage(reply)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := restored.DecryptWhisperMessage(ct)
	if err != nil {
		t.Fatalf("restored session failed to decrypt: %v", err)
	}
	if !bytes.Equal(pt, reply) {
		t.Fatalf("plaintext = %q, want %q", pt, reply)
	}
}

func TestDecryptRejectsTamperedCiphertext(t *testing.T) {
	alice, bob, _ := establish(t)

	ct, err := bob.EncryptWhisperMessage([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte{}, ct...)
	tampered[len(tampered)-10] ^= 0xff

	if _, err := alice.DecryptWhisperMessage(tampered); err == nil {
		t.Fatal("decrypting tampered ciphertext did not error")
	}
}

func TestX3dhRequiresOpk(t *testing.T) {
	_, aliceIDPriv := newIdentity(t)
	bobIDPub, bobIDPriv := newIdentity(t)

	spkPub, spkPriv, spkSig, err := CreateNewSpk(bobIDPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateInitialMessage(aliceIDPriv, bobIDPub, spkPub, spkSig, nil); err == nil {
		t.Error("CreateInitialMessage without an OPK did not error")
	}

	ekPub, _, err := CreateNewOpk()
	if err != nil {
		t.Fatal(err)
	}
	aliceIDPub, _ := newIdentity(t)
	if _, err := ReceiveInitialMessage(bobIDPriv, aliceIDPub, spkPub, spkPriv, nil, ekPub); err == nil {
		t.Error("ReceiveInitialMessage without an OPK did not error")
	}
}

func TestCreateInitialMessageRejectsBadSpkSignature(t *testing.T) {
	_, aliceIDPriv := newIdentity(t)
	bobIDPub, bobIDPriv := newIdentity(t)

	spkPub, _, spkSig, err := CreateNewSpk(bobIDPriv)
	if err != nil {
		t.Fatal(err)
	}
	opkPub, _, err := CreateNewOpk()
	if err != nil {
		t.Fatal(err)
	}

	tamperedSpk := append([]byte{}, spkPub...)
	tamperedSpk[0] ^= 0xff
	if _, _, err := CreateInitialMessage(aliceIDPriv, bobIDPub, tamperedSpk, spkSig, opkPub); err == nil {
		t.Error("accepted a signed prekey that doesn't match its signature")
	}
}

func TestParsePreKeyMessage(t *testing.T) {
	_, _, firstMsg := establish(t)

	pm, err := ParsePreKeyMessage(firstMsg)
	if err != nil {
		t.Fatalf("ParsePreKeyMessage: %v", err)
	}
	if len(pm.IdentityKey) != 32 || len(pm.BaseKey) != 32 {
		t.Fatalf("expected raw 32-byte keys, got IdentityKey=%d BaseKey=%d", len(pm.IdentityKey), len(pm.BaseKey))
	}
	if pm.SignedPreKeyID != 1 || pm.RegistrationID != 42 {
		t.Fatalf("metadata mismatch: %+v", pm)
	}
	if len(pm.Message) == 0 {
		t.Fatal("Message (embedded WhisperMessage) is empty")
	}
}

func TestSerializeParseKeyRoundTrip(t *testing.T) {
	pub, _ := newIdentity(t)
	serialized := serializeKey(pub)
	if len(serialized) != 33 {
		t.Fatalf("serialized key is %d bytes, want 33", len(serialized))
	}
	if serialized[0] != djbType {
		t.Fatalf("serialized key type byte = 0x%02x, want 0x%02x", serialized[0], djbType)
	}
	parsed, err := parseKey(serialized)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed, pub) {
		t.Fatal("parseKey did not recover the original key")
	}
}

// TestLateMessage checks a message arriving after its sender's next ratchet
// step is still decrypted, once, and a forged one in its place doesn't use up
// its key.
func TestLateMessage(t *testing.T) {
	alice, bob, _ := establish(t)
	send := func(from *Session, text string) []byte {
		t.Helper()
		ct, err := from.EncryptWhisperMessage([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
	receive := func(to *Session, ct []byte, want string) {
		t.Helper()
		if got, err := to.DecryptWhisperMessage(ct); err != nil || string(got) != want {
			t.Fatalf("decrypted %q, %v, want %q", got, err, want)
		}
	}

	late, last := send(alice, "a1"), send(alice, "a2")
	receive(alice, send(bob, "b0"), "b0")
	receive(bob, send(alice, "a3"), "a3")

	forged := bytes.Clone(late)
	forged[len(forged)-1] ^= 1
	if _, err := bob.DecryptWhisperMessage(forged); err == nil {
		t.Fatal("forged message decrypted")
	}
	receive(bob, last, "a2")
	receive(bob, late, "a1")
	if _, err := bob.DecryptWhisperMessage(late); err == nil {
		t.Fatal("replayed message decrypted")
	}
	if n := len(bob.skipped); n != 0 {
		t.Errorf("%d keys kept after use", n)
	}

	receive(alice, send(bob, "b1"), "b1")
	receive(bob, send(alice, "a4"), "a4")
}
