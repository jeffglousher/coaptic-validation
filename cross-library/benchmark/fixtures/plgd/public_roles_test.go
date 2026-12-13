// Test-only observer, compiled beside the selected unmodified package files.
// The only inputs are the public examples in RFC 8613, Appendix C.1 through C.3.
package oscore

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestPublicRoles(t *testing.T) {
	decode := func(s string) []byte {
		if s == "-" {
			return nil
		}
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal("invalid public fixture")
		}
		return b
	}
	check := func(b []byte, err error) string {
		if err != nil {
			t.Fatal("public vector operation failed")
		}
		return hex.EncodeToString(b)
	}
	const salt = "9e7ca92223786340"
	examples := []struct{ salt, context, client string }{
		{salt, "-", ""},
		{"-", "-", "00"},
		{salt, "37cbf3210017a2d3", ""},
	}
	// Open uses the independent AESCCM reference for the other role.
	// A failure of the stock sender must not change a receiver's test input.
	inputs := [3][2]string{
		{"6eda23778a9abc395b4a7a23388cb5", "c9502601649e480cbdc867f3a0bdfe"},
		{"83949330c2f4084737fa6a73ed58e6", "c62c83b30deaf6cab8cd284da3a396"},
		{"f13ce86dbca54412c7ba7ae127a6f5", "639761fd8fde76306bb0921bccf63a"},
	}
	var rows []map[string]string
	for index, v := range examples {
		for role := 1; role <= 2; role++ {
			sid, rid := v.client, "01"
			if role == 2 {
				sid, rid = rid, sid
			}
			cfg := ContextConfig{
				MasterSecret: decode("0102030405060708090a0b0c0d0e0f10"),
				MasterSalt:   decode(v.salt), IDContext: decode(v.context),
				SenderID: decode(sid), RecipientID: decode(rid),
				Algorithm:                    AEADAlgorithmAESCCM16_64_128,
				UnsafeVolatileSenderSequence: true, AcceptReplayStateLoss: true,
			}
			ctx, err := NewContext(cfg)
			if err != nil {
				t.Fatal("public context creation failed")
			}
			key := func(id []byte) string {
				return check(deriveKey(cfg.MasterSecret, cfg.MasterSalt, id,
					cfg.IDContext, "Key", 16, cfg.Algorithm))
			}
			// Cross-check the live context as well as the two function calls.
			// The independent verifier computes the sealed body from RFC values.
			partial, sealed, err := ctx.Seal([]byte("fixture"), func([]byte) ([]byte, error) {
				return []byte("C.1-C.3"), nil
			})
			encoded := hex.EncodeToString(sealed)
			if err != nil {
				encoded = "refused"
			}
			input := inputs[index][role-1]
			plain, err := ctx.Open([]byte{0}, decode(input), []byte("C.1-C.3"))
			opened := hex.EncodeToString(plain)
			if err != nil {
				opened = "refused"
			}
			rows = append(rows, map[string]string{
				"section": fmt.Sprintf("C.%d.%d", index+1, role),
				"salt":    v.salt, "context": v.context,
				"sid": hex.EncodeToString(ctx.SenderID()), "rid": hex.EncodeToString(ctx.RecipientID()),
				"sender": key(cfg.SenderID), "recipient": key(cfg.RecipientID),
				"iv":              hex.EncodeToString(ctx.commonIV),
				"sender_nonce":    check(ctx.nonce([]byte{0}, cfg.SenderID)),
				"recipient_nonce": check(ctx.nonce([]byte{0}, cfg.RecipientID)),
				"partial":         hex.EncodeToString(partial), "sealed": encoded,
				"open_input": input, "opened": opened,
			})
		}
	}
	raw, err := json.Marshal(rows)
	if err != nil || os.WriteFile("observed.json", raw, 0600) != nil {
		t.Fatal("cannot record fixture")
	}
}
