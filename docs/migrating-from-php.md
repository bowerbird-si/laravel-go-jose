# Migrating from PHP

| PHP | Go |
| --- | --- |
| JWKFactory | `Generate`, `Secret`, `Import`, `ParseKey` |
| JWKSet | `Set.Select`, `Set.Rotate`, `Set.PublicJSON` |
| JWSBuilder and JWSVerifier | `Limits.Sign`, `Limits.Verify` |
| JWEBuilder and JWEDecrypter | `Limits.Encrypt`, `Limits.Decrypt` |
| ClaimCheckerManager | `Claims.Validate` |
| NestedTokenLoader | `Service.OpenNested` |
| JKUFactory and X5UFactory | `Fetch` |

## Algorithms and wire formats

Use HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, Ed25519 or ML-DSA-44/65/87. Legacy EdDSA is for verification only. Use compact for one signer or recipient. Flattened JSON also carries one. General JSON supports arrays. For detached signatures pass the original bytes to verification. An unencoded compact payload containing a period must be detached.

For encryption select dir, RSA-OAEP or RSA-OAEP-256, AES key wrap, AES-GCM key wrap, ECDH-ES with or without key wrap, or PBES2. Content encryption supports A128GCM, A192GCM, A256GCM, A128CBC-HS256, A192CBC-HS384 and A256CBC-HS512.

## Differences from PHP

- Laravel profiles require exp by default and accept compact tokens only. The core leaves exp optional. Expiration starts at the stated instant.
- Set analysis reports absent and repeated IDs. The PHP analyzer catalog and password strength scoring are unavailable.
- Use PEM, DER or X.509. Convert PKCS#12 in a separate key provisioning step.
- ES256K, Ed448 and X25519 are unavailable in the Go provider.
- The provider implements ephemeral ECDH-ES. Static ECDH-SS is unavailable.
- Applications manage key provisioning separately. The Symfony key management commands are omitted.
- Symfony services do not apply to Laravel.
- The optional unsecured extension is excluded. Require authenticated signatures.
- Version 5 has no compression provider. Reject zip headers.
- Only protected signing headers are accepted. Key references in tokens cannot initiate network requests.
- Bind an allowed algorithm to each key instead of dynamically registering algorithms.
- Select a recipient by index. DecryptWithAAD requires an exact external AAD match.

## Related packages

- [jwt-auth](https://github.com/bowerbird-si/laravel-go-jwt-auth) provides a login guard, refresh and revocation.
- [pki](https://github.com/bowerbird-si/laravel-go-pki) handles certificate chains and certification path validation.
- [oauth2-server](https://github.com/bowerbird-si/laravel-go-oauth2-server) issues access tokens and implements OAuth grants.

Use JOSE directly when the application owns the message format and needs to exchange signed or encrypted data with another service. The provider handles PEM and DER import without a second certificate stack.

## Profile policy

Use `AllowMissingExpiration` only when your application allows a missing expiration. An explicit requirement for `exp` still applies. Present `exp`, `nbf` and `iat` values are always checked, including fractional seconds. At zero leeway a token expires exactly at `exp`. PHP checks for a later clock reading. Set issuer and audience separately for each application.

A direct key may identify its content algorithm in `alg`. Import it under `dir` and select that same content algorithm for both operations. RSA key management accepts `wrapKey` or `encrypt` for sending and `unwrapKey` or `decrypt` for receiving.

Use `Import` for JWK documents with `key_ops`. The go-jose type passed to `Bind` has already discarded that field. `ParseKey` accepts up to 64 KiB of PEM or DER. Claim numbers are `json.Number`. Use the original decimal string for IDs outside the signed 64-bit range. Issuer, subject and audience are string pointers. Only `nil` skips a comparison.
