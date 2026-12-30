# Getting started

Register `laraveljose.Config` with the application. Each entry is a `Profile`. Resolve the registered `Service` for the request.

Load keys from your application key store during startup. Set the signature, management and content algorithms independently. Set the claims policy for each profile. The profile name comes from your application. Only expose the public JWKS for profiles intended for publication.

The following framework-free example generates a temporary key, signs a message and verifies it in the same process.

```go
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
```

Read [Security](security.md) before accepting tokens from another service.
