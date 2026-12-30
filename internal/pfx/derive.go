// Package pfx implements legacy formats needed only when importing authenticated PKCS#12 stores.
package pfx

import (
	"bytes"
	"crypto/subtle"
	"hash"
)

// Derive implements RFC 7292 Appendix B.2. The caller supplies the BMPString
// password including its terminator and checks the iteration budget first.
func Derive(h hash.Hash, salt, password []byte, iterations int, purpose byte, length int) []byte {
	width := h.BlockSize()
	d := bytes.Repeat([]byte{purpose}, width)
	var input []byte
	for _, part := range [][]byte{salt, password} {
		padded := (len(part) + width - 1) / width * width
		for i := range padded {
			input = append(input, part[i%len(part)])
		}
	}
	defer clear(input)
	output := make([]byte, length)
	digest := make([]byte, 0, h.Size())
	defer clear(digest[:cap(digest)])
	for offset := 0; offset < length; {
		h.Reset()
		h.Write(d)
		h.Write(input)
		digest = h.Sum(digest[:0])
		for i := 1; i < iterations; i++ {
			h.Reset()
			h.Write(digest)
			digest = h.Sum(digest[:0])
		}
		offset += copy(output[offset:], digest)
		if offset == length {
			break
		}
		// Add the repeated digest plus one to each big-endian block independently.
		for start := 0; start < len(input); start += width {
			carry := 1
			for j := width - 1; j >= 0; j-- {
				sum := int(input[start+j]) + int(digest[j%len(digest)]) + carry
				input[start+j] = byte(sum)
				carry = sum >> 8
			}
		}
	}
	return output
}

// Unpad checks a full final block before returning the PKCS#7 payload.
func Unpad(data []byte, block int) ([]byte, bool) {
	if block < 1 || block > 255 || len(data) == 0 || len(data)%block != 0 {
		return nil, false
	}
	n := int(data[len(data)-1])
	valid := subtle.ConstantTimeLessOrEq(1, n) & subtle.ConstantTimeLessOrEq(n, block)
	for i := 1; i <= block; i++ {
		match := subtle.ConstantTimeByteEq(data[len(data)-i], byte(n))
		valid &= match | subtle.ConstantTimeLessOrEq(n+1, i)
	}
	if valid != 1 {
		return nil, false
	}
	return data[:len(data)-n], true
}
