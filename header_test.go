package jose

import (
	"fmt"
	"testing"
)

func TestProtectedHeaderPolicy(t *testing.T) {
	fields := object{}
	for i := range 64 {
		fields[fmt.Sprint(i)] = i
	}
	check := func(want bool) {
		_, err := header(raw.EncodeToString([]byte(encode(fields))))
		if (err == nil) != want {
			t.Fatal("header names")
		}
	}
	check(true)
	fields["extra"] = 1
	check(false)
	for _, s := range []string{`{"kid":null}`, `{"a":{"x":1,"x":1}}`, `{"zip":"DEF"}`, `{"jku":""}`} {
		if _, e := header(raw.EncodeToString([]byte(s))); e == nil {
			t.Fatal("header policy")
		}
	}
}

func TestSegmentSizes(t *testing.T) {
	parts := []string{"e30", "", raw.EncodeToString(make([]byte, 12)), "AQ", raw.EncodeToString(make([]byte, 16))}
	if !validParts(parts, nil, "dir", "A256GCM") {
		t.Fatal("GCM layout")
	}
	for _, tag := range []string{raw.EncodeToString(make([]byte, 15)), raw.EncodeToString(make([]byte, 17)), parts[4] + "\n"} {
		parts[4] = tag
		if validParts(parts, nil, "dir", "A256GCM") {
			t.Fatal("GCM tag")
		}
	}
}
