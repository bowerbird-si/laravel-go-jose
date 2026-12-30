package pfx

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"testing"
)

func decode(t *testing.T, s string) []byte {
	t.Helper()
	v, e := hex.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return v
}

// OpenSSL 3 PKCS12KDF with a terminated UTF-16BE "test" password.
// Request more than one digest to exercise the block update.
func TestDerive(t *testing.T) {
	for _, v := range []struct {
		newHash func() hash.Hash
		purpose byte
		want    string
	}{
		{sha1.New, 1, "5488b88d42bb3982f418e3cbc41f998b20989b532552b4b5f44eb69c829455f5e7a79986400b0559"},
		{sha1.New, 2, "f5b2d4ba292c58893170f6768091d2c443019ce57bcfe3206c4e702cd35323892a2ccb3885961bec"},
		{sha1.New, 3, "8d2872fd0089641f507111c8401c181f5c547ed7441a92e7a69e2f95c879fcb039a03c3eae0099a0"},
		{sha256.New, 1, "7e7839b6941f07695dd70b5bf8404f761af3e43533c682948e1534da2094774a98548953acfd2e05"},
		{sha256.New, 2, "89a797c6dec86563cd99b37a455214986e4bf4d256d3f41f95bd9e82ae904e077d3490483ab99e24"},
		{sha256.New, 3, "1a115774cb9d891e398ef6dbd158672ca1621a7787b1b9e29d6913f443c2eaff8dea39da1a01e4b9"},
	} {
		got := Derive(v.newHash(), decode(t, "0102030405060708"), decode(t, "00740065007300740000"), 17, v.purpose, 40)
		if hex.EncodeToString(got) != v.want {
			t.Errorf("digest length %d purpose %d", v.newHash().Size(), v.purpose)
		}
	}
}

// RFC 2268 section 5, in decryption order.
func TestRC2(t *testing.T) {
	for _, v := range []struct {
		bits                   int
		key, ciphertext, plain string
	}{
		{63, "0000000000000000", "ebb773f993278eff", "0000000000000000"},
		{64, "ffffffffffffffff", "278b27e42e2f0d49", "ffffffffffffffff"},
		{64, "3000000000000000", "30649edf9be7d2c2", "1000000000000001"},
		{64, "88", "61a8a244adacccf0", "0000000000000000"},
		{64, "88bca90e90875a", "6ccf4308974c267f", "0000000000000000"},
		{64, "88bca90e90875a7f0f79c384627bafb2", "1a807d272bbe5db1", "0000000000000000"},
		{128, "88bca90e90875a7f0f79c384627bafb2", "2269552ab0f85ca6", "0000000000000000"},
		{129, "88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e", "5b78d3a43dfff1f1", "0000000000000000"},
	} {
		b, e := NewRC2(decode(t, v.key), v.bits)
		if e != nil {
			t.Fatal(e)
		}
		buf := decode(t, v.ciphertext)
		b.Decrypt(buf, buf)
		if hex.EncodeToString(buf) != v.plain {
			t.Errorf("effective bits %d, key length %d", v.bits, len(v.key)/2)
		}
	}
}

func TestPadding(t *testing.T) {
	for _, block := range []int{8, 16} {
		for n := 1; n <= block; n++ {
			buf := bytes.Repeat([]byte{byte(n)}, block)
			if data, ok := Unpad(buf, block); !ok || len(data) != block-n {
				t.Fatal("valid padding")
			}
			for i := block - n; i < block; i++ {
				buf[i] = 0
				if _, ok := Unpad(buf, block); ok {
					t.Fatal("padding byte", i)
				}
				buf[i] = byte(n)
			}
		}
	}
}
