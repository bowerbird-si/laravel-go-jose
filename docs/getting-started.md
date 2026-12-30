# Getting started

Install the package for Laravel for Go 0.7.

```sh
go get github.com/bowerbird-si/laravel-go-jose@v0.2.0
```

This example generates a temporary key, signs a message and verifies it in the same process. It needs no
Laravel application.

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

## Verify tokens in an application

Each entry of `laraveljose.Config` is a named profile with its own keys, algorithm and claim policy. Add the
config to `Packages` in `laravel.Options`, then call `laraveljose.From` in a handler.

```go
package main

import (
	"net/http"
	"os"

	jose "github.com/bowerbird-si/laravel-go-jose"
	"github.com/bowerbird-si/laravel-go-jose/laraveljose"
	"go.laravel.com/date"
	"go.laravel.com/web"
)

// Profiles is the package to add to laravel.Options.Packages.
func Profiles() (laraveljose.Config, error) {
	pem, err := os.ReadFile("storage/keys/orders-2026-12.pem")
	if err != nil {
		return nil, err
	}
	key, err := jose.ParseKey(pem, "2026-12", "ES256")
	if err != nil {
		return nil, err
	}
	issuer, audience := "https://orders.example", "billing"
	return laraveljose.Config{
		"orders": {
			Keys:      jose.Set{key},
			Signature: "ES256",
			Claims:    jose.Claims{Issuer: &issuer, Audience: &audience},
		},
	}, nil
}

// Order handles a request with a bearer token from the orders service.
func Order(r *web.Request) *web.Response {
	claims, err := laraveljose.From(r.Context()).Verify("orders", "2026-12", r.BearerToken(), date.Now(r.Context()))
	if err != nil {
		return web.Abort(http.StatusUnauthorized)
	}
	return web.JSON(claims["order"])
}
```

`2026-12` is the ID of the key that signed the token. A token with a bad signature, another issuer or audience,
or a missing or past expiration is refused. The handler answers all of them with status 401.

Load keys from your application's key store during startup. Set `Management` and `Content` as well when a profile encrypts.
`Service.JWKS` returns the public keys of a profile for other services. Publish it only for profiles that others need
to verify.

Read [Security](security.md) before accepting tokens from another service.


## Manage keys with Artisan

Register the service provider, then run these commands in the application directory. Keep private files outside the web root and source control.

```sh
artisan jose:generate --alg ES256K --kid orders --output orders.json
artisan jose:public --alg ES256K --input orders.json
artisan jose:thumbprint --alg ES256K --input orders.json
artisan jose:generate-set --alg ES256K --kid orders --count 2 --output set.json
artisan jose:rotate --alg ES256K --kid next --count 2 --input set.json --output next.json
artisan jose:analyze --input next.json
artisan jose:load --alg ES256K --kid imported --input key.pem --output imported.json
```

Rotation keeps all old keys by default and puts the new key first. Pass `--count` to limit the total, including the new key. At 128 keys, supply a count before rotating again. Without `--force`, the destination file system must support hard links.

File output uses mode 0600 on Unix. Supply `--force` to replace an existing file. The same algorithm applies to all entries during rotation.

With ECDH-ES, `--bits 255` selects X25519. The default `--bits 256` selects P-256. Analyze the set for mixed material and individual keys for parameter diagnostics.
