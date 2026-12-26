package main

import (
	"bytes"
	"testing"
)

func TestCombinedBoundary(t *testing.T) {
	m3 := append([]byte{0x52}, make([]byte, 18)...)
	raw := append([]byte{0x93, 9, 0, 0x37, 0xc0, 0xff}, m3...)
	tail := []byte("independent ciphertext placeholder")
	raw = append(raw, tail...)
	m, outer, err := split(raw)
	if err != nil || !bytes.Equal(m, m3) || !bytes.Equal(outer.Payload, tail) || len(outer.Options) != 1 || !bytes.Equal(outer.Options[0].Value, []byte{9, 0, 0x37}) {
		t.Fatal("wrong split")
	}
	for i := 0; i <= 25; i++ {
		if _, _, err := split(raw[:i]); err == nil {
			t.Fatalf("accepted incomplete %d", i)
		}
	}
	for i := 0; i <= 6; i++ {
		changed := bytes.Clone(raw)
		changed[i] ^= 1
		if _, _, err := split(changed); err == nil {
			t.Fatalf("wrong framing %d", i)
		}
	}
}

func TestApplicationBinding(t *testing.T) {
	challenge := make([]byte, 16)
	other := bytes.Clone(challenge)
	other[15] = 1
	for _, request := range []bool{false, true} {
		msg := application(request, challenge)
		if !exact(msg, request, challenge) || exact(msg, !request, challenge) || exact(msg, request, other) {
			t.Fatal("method or challenge")
		}
		msg.Options = nil
		if exact(msg, request, challenge) {
			t.Fatal("missing options")
		}
	}
}
