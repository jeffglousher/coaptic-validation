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
	var rows []map[string]string
	for index, v := range examples {
		var pair []*Context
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
			pair = append(pair, ctx)
			key := func(id []byte) string {
				return check(deriveKey(cfg.MasterSecret, cfg.MasterSalt, id,
					cfg.IDContext, "Key", 16, cfg.Algorithm))
			}
			// Cross-check the live context as well as the two function calls.
			// The independent verifier computes the sealed body from RFC values.
			partial, sealed, err := ctx.Seal([]byte("fixture"), func([]byte) ([]byte, error) {
				return []byte("C.1-C.3"), nil
			})
			if err != nil {
				t.Fatal("public context Seal failed")
			}
			rows = append(rows, map[string]string{
				"section": fmt.Sprintf("C.%d.%d", index+1, role),
				"salt":    v.salt, "context": v.context,
				"sid": hex.EncodeToString(ctx.SenderID()), "rid": hex.EncodeToString(ctx.RecipientID()),
				"sender": key(cfg.SenderID), "recipient": key(cfg.RecipientID),
				"iv":              hex.EncodeToString(ctx.commonIV),
				"sender_nonce":    check(ctx.nonce([]byte{0}, cfg.SenderID)),
				"recipient_nonce": check(ctx.nonce([]byte{0}, cfg.RecipientID)),
				"partial":         hex.EncodeToString(partial), "sealed": hex.EncodeToString(sealed),
			})
		}
		for i, ctx := range pair {
			peer := rows[len(rows)-1-i]
			plain, err := ctx.Open(decode(peer["partial"]), decode(peer["sealed"]), []byte("C.1-C.3"))
			if err != nil {
				rows[len(rows)-2+i]["opened"] = "refused"
			} else {
				rows[len(rows)-2+i]["opened"] = hex.EncodeToString(plain)
			}
		}
	}
	raw, err := json.Marshal(rows)
	if err != nil || os.WriteFile("observed.json", raw, 0600) != nil {
		t.Fatal("cannot record fixture")
	}
}
