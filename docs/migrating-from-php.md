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

- Set analysis reports absent and repeated IDs. The PHP analyzer catalog and password strength scoring are unavailable.
- Use PEM, DER or X.509. Convert PKCS#12 in a separate key provisioning step.
- ES256K and Ed448 are unavailable in the Go provider.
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
