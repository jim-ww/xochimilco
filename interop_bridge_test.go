// SPDX-FileCopyrightText: 2026 jim-ww
//
// SPDX-License-Identifier: GPL-3.0-or-later

// This file drives devtest/omemo-interop/bridge.py, a JSON-lines RPC wrapper
// around Syndace's python-omemo (twomemo + oldmemo backends) - a real,
// independently maintained implementation of both OMEMO 2 and legacy OMEMO
// deployed in production (Gajim) against Conversations/Dino. Tests built on
// top of this file exist to catch exactly the kind of bug a same-language
// round-trip test structurally cannot: this package encoding something
// self-consistently but wrong, e.g. legacysignal's WhisperMessage protobuf
// field numbers being shifted by one, found via this exact mechanism.
package xochimilco

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var (
	pythonOnce sync.Once
	pythonPath string
	pythonErr  error
)

// interopDir builds and returns the absolute path to the nix-provided
// python interpreter that has twomemo/oldmemo/omemo on its sys.path,
// memoized for the whole test binary run.
func interopPython(t *testing.T) string {
	t.Helper()

	pythonOnce.Do(func() {
		if _, err := exec.LookPath("nix"); err != nil {
			pythonErr = fmt.Errorf("nix not found in PATH: %w", err)
			return
		}

		dir, err := filepath.Abs("devtest/omemo-interop")
		if err != nil {
			pythonErr = err
			return
		}

		cmd := exec.Command("nix", "build", ".#default", "--no-link", "--print-out-paths")
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			pythonErr = fmt.Errorf("nix build devtest/omemo-interop#default: %w", err)
			return
		}

		lines := strings.Fields(strings.TrimSpace(string(out)))
		if len(lines) == 0 {
			pythonErr = fmt.Errorf("nix build printed no store path")
			return
		}
		pythonPath = filepath.Join(lines[len(lines)-1], "bin", "python3")
	})

	if pythonErr != nil {
		t.Skipf("skipping OMEMO interop test, reference implementation unavailable: %v", pythonErr)
	}
	return pythonPath
}

// pyBridge is a live devtest/omemo-interop/bridge.py subprocess speaking a
// JSON-lines request/response RPC protocol (see that file's module
// docstring for the command reference).
type pyBridge struct {
	w *bufio.Writer
	r *bufio.Scanner
}

func newPyBridge(t *testing.T) *pyBridge {
	t.Helper()

	python := interopPython(t)
	dir, err := filepath.Abs("devtest/omemo-interop")
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(python, "bridge.py")
	cmd.Dir = dir

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("bridge stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("bridge stdout pipe: %v", err)
	}

	var stderr strings.Builder
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("starting bridge.py: %v", err)
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 8<<20)

	b := &pyBridge{w: bufio.NewWriter(stdin), r: scanner}

	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
		if t.Failed() && stderr.Len() > 0 {
			t.Logf("bridge.py stderr:\n%s", stderr.String())
		}
	})

	return b
}

// call sends req and returns the parsed response, failing the test if the
// bridge reports an error or the pipe closes unexpectedly.
func (b *pyBridge) call(t *testing.T, req map[string]any) map[string]any {
	t.Helper()

	data, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshaling bridge request %v: %v", req["cmd"], err)
	}
	if _, err := b.w.Write(data); err != nil {
		t.Fatalf("writing bridge request: %v", err)
	}
	if err := b.w.WriteByte('\n'); err != nil {
		t.Fatalf("writing bridge request: %v", err)
	}
	if err := b.w.Flush(); err != nil {
		t.Fatalf("flushing bridge request: %v", err)
	}

	if !b.r.Scan() {
		t.Fatalf("bridge closed unexpectedly waiting for a reply to %v: %v", req["cmd"], b.r.Err())
	}

	var resp map[string]any
	if err := json.Unmarshal(b.r.Bytes(), &resp); err != nil {
		t.Fatalf("parsing bridge response to %v: %v (raw: %s)", req["cmd"], err, b.r.Bytes())
	}
	if ok, _ := resp["ok"].(bool); !ok {
		t.Fatalf("bridge call %v failed: %v", req["cmd"], resp["error"])
	}
	return resp
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decoding base64 %q: %v", s, err)
	}
	return b
}

// respBytes reads a required base64 string field.
func respBytes(t *testing.T, resp map[string]any, key string) []byte {
	t.Helper()
	s, ok := resp[key].(string)
	if !ok {
		t.Fatalf("bridge response missing string field %q: %v", key, resp)
	}
	return unb64(t, s)
}

// respOptBytes reads an optional (possibly JSON null) base64 string field.
func respOptBytes(t *testing.T, resp map[string]any, key string) []byte {
	t.Helper()
	v, ok := resp[key]
	if !ok || v == nil {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("bridge response field %q is not a string: %v", key, v)
	}
	return unb64(t, s)
}

// frame33/unframe33 add/strip the 0x05 "DJB type" byte legacy OMEMO's wire
// format prefixes every Curve25519 public key with - matching
// legacysignal's unexported serializeKey/parseKey, duplicated here since
// this file lives in package xochimilco, one level up.
func frame33(pub []byte) []byte { return append([]byte{0x05}, pub...) }

func unframe33(t *testing.T, wire []byte) []byte {
	t.Helper()
	if len(wire) != 33 || wire[0] != 0x05 {
		t.Fatalf("public key not in 33-byte 0x05-framed wire format: % x", wire)
	}
	return wire[1:]
}

// lateFromPython has alice, python, send messages of which some arrive only
// after her next ratchet step. receive decrypts one of hers in Go, reply sends
// her one from Go.
func lateFromPython(t *testing.T, bridge *pyBridge, receive func(msg map[string]any) (string, error), reply func(text string)) {
	t.Helper()

	send := func(text string) map[string]any {
		return bridge.call(t, map[string]any{
			"cmd": "encrypt", "id": "alice", "session": "alice_sess", "plaintext_b64": b64([]byte(text)),
		})
	}
	expect := func(msg map[string]any, want string) {
		t.Helper()
		if got, err := receive(msg); err != nil || got != want {
			t.Fatalf("go decrypted %q, %v, want %q", got, err, want)
		}
	}

	first, late, last := send("first"), send("late"), send("last")
	expect(first, "first")
	reply("go ahead")
	expect(send("next"), "next")
	expect(last, "last")
	expect(late, "late")
	if _, err := receive(late); err == nil {
		t.Fatal("replayed message decrypted")
	}
	reply("still there?")
	expect(send("yes"), "yes")
}
