# laravel-go-jose

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-jose/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-jose/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-jose) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-jose/) [![PHP parity: core](https://img.shields.io/badge/parity-core%20%C2%B7%209%20fixtures-green?style=flat&logo=php)](#php-parity) [![Go 1.27.0](https://img.shields.io/badge/Go-1.27.0-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`web-token/jwt-library`](https://github.com/web-token/jwt-library): sign and encrypt messages, manage JSON Web Keys and check JWT claims.

The framework-free core handles compact and JSON messages. The Laravel adapter selects a configured key set and checks JWT claims. PHP generates the conformance fixtures.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-jose@v0.1.0
```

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

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## PHP parity

<!-- kit:parity -->
Follows [web-token/jwt-library](https://github.com/web-token/jwt-library) 5.0.0 (commit `186a9a434225`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| core | 26 | 15 | 11 | 0 | 9 | 2026-12-30 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-jose/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

The [key management guide](docs/getting-started.md#manage-keys-with-artisan) covers generation, rotation and diagnostics. Use ES256K or Ed448 for signatures and X25519 for key agreement.

## Differences from PHP

- Laravel profiles require exp by default and accept compact tokens only. The core leaves exp optional. Expiration starts at the stated instant.
- Key analysis omits zxcvbn password scoring. Ed25519 diagnostics check encoding and small order without requiring the optional sodium subgroup test.
- PKCS#12 import requires an authenticated store with one key and bounded derivation counts.
- The provider implements ephemeral ECDH-ES. Static ECDH-SS is unavailable.
- Seven Artisan operations use JSON and require an output path for private keys.
- Symfony services do not apply to Laravel.
- The optional unsecured extension is excluded. Require authenticated signatures.
- Version 5 has no compression provider. Reject zip headers.
- Only protected signing headers are accepted. Key references in tokens cannot initiate network requests.
- Bind an allowed algorithm to each key instead of dynamically registering algorithms.
- PHP reads external AAD from the JWE. The caller must also supply the expected bytes here.

See the [migration guide](docs/migrating-from-php.md) for algorithm support and related packages.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-jose/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-jose` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27.0 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
31 tests · 9 PHP fixtures · 2 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-jose`](https://github.com/bowerbird-si/laravel-rust-jose): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [web-token/jwt-library](https://github.com/web-token/jwt-library). Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
