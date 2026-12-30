package jose_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-jose"
)

func TestKeyInUnexportedFieldPrintsNoMaterial(t *testing.T) {
	secret := []byte("synthetic-secret-synthetic-secret")
	key, err := jose.Secret(secret, "kid", "HS256")
	if err != nil {
		t.Fatal(err)
	}
	holder := struct {
		key  jose.Key
		ptr  *jose.Key
		keys jose.Set
	}{key, &key, jose.Set{key}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		for _, value := range []any{holder, &holder, key, &key, jose.Set{key}} {
			got := fmt.Sprintf(verb, value)
			for _, leak := range []string{string(secret), fmt.Sprintf("%x", secret), fmt.Sprintf("%X", secret), strings.Trim(fmt.Sprintf("%d", secret), "[]"), strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", secret), "[]byte{"), "}")} {
				if strings.Contains(got, leak) {
					t.Errorf("%s of %T prints key material", verb, value)
				}
			}
		}
	}
}

func TestZeroKeyIsRefused(t *testing.T) {
	var key jose.Key
	if _, err := key.Public(); err == nil {
		t.Error("Public accepted a zero key")
	}
	if got := fmt.Sprintf("%v", key); got != `Key("", "")` {
		t.Errorf("zero key prints %s", got)
	}
}
