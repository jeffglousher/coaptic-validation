package main

import (
	"bytes"
	"testing"

	"github.com/aquilliam/oscore"
	"github.com/plgd-dev/go-coap/v3/message"
	"github.com/plgd-dev/go-coap/v3/udp/coder"
)

// Cross both the plgd wire representation and the adapter's provider mapping.
func roundtrip(t *testing.T, m *oscore.Message, typ message.Type) *oscore.Message {
	t.Helper()
	var raw [maxDatagram]byte
	n, err := encode(raw[:], typ, 42, message.Token{1, 2, 3}, m)
	if err != nil {
		t.Fatal("encode")
	}
	frame := message.Message{Options: make(message.Options, 0, 16)}
	used, err := coder.DefaultCoder.Decode(raw[:n], &frame)
	if err != nil || used != n || frame.Type != typ || frame.MessageID != 42 || !bytes.Equal(frame.Token, []byte{1, 2, 3}) {
		t.Fatal("decode")
	}
	return outer(frame)
}

func testContext(t *testing.T, server, wrong bool, seq uint64) *oscore.Context {
	t.Helper()
	c, err := fixture(server, wrong, seq)
	if err != nil {
		t.Fatal("test association")
	}
	return c
}

func corrupt(m *oscore.Message) *oscore.Message {
	copyOf := *m
	copyOf.Payload = bytes.Clone(m.Payload)
	copyOf.Payload[len(copyOf.Payload)-1] ^= 1
	return &copyOf
}

func TestAuthenticationAndReplayDoNotWrite(t *testing.T) {
	server := testContext(t, true, false, 0)
	client := config{method: oscore.PUT, path: "methods", payload: []byte("alpha"), context: testContext(t, false, false, 100)}
	var state resource
	submit := func(m *oscore.Message, want string, code oscore.Code, updates int) *oscore.Message {
		t.Helper()
		out, got, action, err := state.dispatch(server, roundtrip(t, m, message.Confirmable))
		if err != nil || got != code || action != want || state.updates != updates {
			t.Fatalf("expected %s, code %d, updates %d", want, code, updates)
		}
		return roundtrip(t, out, message.Acknowledgement)
	}
	req, x, err := client.request(nil)
	if err != nil {
		t.Fatal("protect")
	}
	bad := submit(corrupt(req), "decrypt", oscore.BadRequest, 0)
	if _, err = x.UnprotectResponse(bad); err == nil {
		t.Fatal("accepted an unprotected error")
	}
	answer := submit(req, "write", oscore.Created, 1)
	if _, err = x.UnprotectResponse(corrupt(answer)); err == nil {
		t.Fatal("accepted corrupt response")
	}
	plain, err := x.UnprotectResponse(answer)
	if err != nil || plain.Code != oscore.Created {
		t.Fatal("protected response recovery")
	}
	submit(req, "replay", oscore.Unauthorized, 1)

	rogue := config{method: oscore.PUT, path: "methods", payload: []byte("poison"), context: testContext(t, false, true, 200)}
	candidate, _, err := rogue.request(nil)
	if err != nil {
		t.Fatal("negative control")
	}
	submit(candidate, "decrypt", oscore.BadRequest, 1)
	rogue.context = nil
	candidate, _, err = rogue.request(nil)
	if err != nil {
		t.Fatal("unprotected control")
	}
	submit(candidate, "plaintext", oscore.Unauthorized, 1)
	if string(state.value) != "alpha" {
		t.Fatal("unauthorized write")
	}

	client.payload = []byte("beta")
	req, _, err = client.request(nil)
	if err != nil {
		t.Fatal("second protected write")
	}
	submit(req, "write", oscore.Changed, 2)
	submit(req, "replay", oscore.Unauthorized, 2)
	client.method, client.payload = oscore.GET, nil
	req, x, err = client.request(nil)
	if err != nil {
		t.Fatal("readback")
	}
	plain, err = x.UnprotectResponse(submit(req, "read", oscore.Content, 2))
	if err != nil || string(plain.Payload) != "beta" {
		t.Fatal("wrong readback")
	}
}

func TestSecondProtectedRequestCarriesEcho(t *testing.T) {
	c := config{method: oscore.GET, path: "test", context: testContext(t, false, false, 0)}
	server := testContext(t, true, false, 0)
	req, x, err := c.request(nil)
	if err != nil {
		t.Fatal("protect")
	}
	_, reply, err := server.UnprotectRequest(req)
	if err != nil {
		t.Fatal("unprotect")
	}
	marker := []byte("fixture")
	msg, err := reply.ProtectResponse(&oscore.Message{Code: oscore.Unauthorized, Options: []oscore.Option{{Number: oscore.Echo, Value: marker}}})
	if err != nil {
		t.Fatal("challenge")
	}
	plain, err := x.UnprotectResponse(roundtrip(t, msg, message.Acknowledgement))
	if err != nil || !bytes.Equal(challenge(plain), marker) {
		t.Fatal("verify challenge")
	}
	req, _, err = c.request(challenge(plain))
	if err != nil {
		t.Fatal("retry")
	}
	got, _, err := server.UnprotectRequest(roundtrip(t, req, message.Confirmable))
	if err != nil || c.context.SenderSequence() != 2 || len(got.Options) != 2 || got.Options[1].Number != oscore.Echo ||
		!bytes.Equal(got.Options[1].Value, marker) {
		t.Fatal("stale or absent Echo")
	}
}
