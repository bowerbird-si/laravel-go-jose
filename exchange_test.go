package jose_test

import (
	"bufio"
	"encoding/json"
	jose "github.com/bowerbird-si/laravel-go-jose"
	"os"
	"testing"
)

func TestExchange(t *testing.T) {
	path := os.Getenv("JOSE_EXCHANGE")
	if path == "" {
		t.Skip("requires PHP exchange input")
	}
	input, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	replies, err := os.OpenFile(path+".go", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer replies.Close()
	scan := bufio.NewScanner(input)
	l := jose.Limits{}
	total := 0
	for scan.Scan() {
		var row struct {
			ID, Alg, Enc, Payload, Token string
			Accept, Detached, Unencoded  bool
			Key                          json.RawMessage
			Format                       jose.Format
		}
		if json.Unmarshal(scan.Bytes(), &row) != nil {
			t.Fatal("invalid case")
		}
		if row.Alg == "Ed448" {
			continue
		}
		k, e := jose.Import(row.Key, row.Alg)
		if e != nil {
			t.Errorf("%s import", row.ID)
			continue
		}
		var p []byte
		if row.Enc == "" {
			var body []byte
			if row.Detached {
				body = []byte(row.Payload)
			}
			p, e = l.Verify(row.Token, k, 0, body, "")
		} else {
			p, e = l.Decrypt(row.Token, k, 0, row.Enc)
		}
		total++
		if (e == nil) != row.Accept || e == nil && string(p) != row.Payload {
			t.Errorf("%s read: %v", row.ID, e)
			continue
		}
		if !row.Accept {
			continue
		}
		var reply string
		if row.Enc == "" {
			reply, e = l.Sign(p, jose.Set{k}, jose.Signing{Format: row.Format, Detached: row.Detached, Unencoded: row.Unencoded})
		} else {
			reply, e = l.Encrypt(p, jose.Set{k}, jose.Encryption{Content: row.Enc, Format: row.Format})
		}
		if e != nil {
			t.Errorf("%s write: %v", row.ID, e)
			continue
		}
		var obj map[string]any
		if json.Unmarshal(scan.Bytes(), &obj) != nil {
			t.Fatal("case")
		}
		obj["reply"] = reply
		if e = json.NewEncoder(replies).Encode(obj); e != nil {
			t.Fatal(e)
		}
	}
	if scan.Err() != nil || total < 2000 {
		t.Fatal("incomplete exchange")
	}
	t.Logf("%d compared", total)
}
