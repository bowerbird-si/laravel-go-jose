# Additional key formats

Use Decred secp256k1 for ES256K, Cloudflare CIRCL for Ed448, jwx for X25519 JOSE agreement and SSLMate for PKCS#12. The standard library handles X25519 key import and generation. Keep go-jose for the existing algorithms.

Use filippo.io/edwards25519 for Ed25519 point diagnostics. The Ed448 diagnostic uses the upstream OKPKey list.

Check visible DER iteration counts before password processing. Refuse encrypted certificate safes because nested work parameters are hidden until after decryption.
