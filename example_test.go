package jose_test

import (
	"fmt"
	"github.com/bowerbird-si/laravel-go-jose"
)

func Example() {
	key, err := jose.Generate("orders", "HS256", 256)
	if err != nil {
		panic(err)
	}
	limits := jose.Limits{}
	token, err := limits.Sign([]byte("paid"), jose.Set{key}, jose.Signing{})
	if err != nil {
		panic(err)
	}
	payload, err := limits.Verify(token, key, 0, nil, "")
	if err != nil {
		panic(err)
	}
	fmt.Println(string(payload))
	// Output: paid
}
