# Additional key formats

Use Go’s crypto/ecdh for X25519 and go-jose for the Concat KDF, AES key wrap and CBC-HMAC. Use crypto/cipher for AES-GCM. Decred secp256k1 handles ES256K and Cloudflare CIRCL handles Ed448. For PKCS#12, use go-cryptobin only for the PKCS#12 KDF, RC2 and padding. The standard library provides PBKDF2, 3DES, AES, HMAC and X.509.

Use filippo.io/edwards25519 for Ed25519 point diagnostics. The Ed448 diagnostic uses the upstream OKPKey list.

Authenticate the store before opening any safe. Charge each iteration count before the corresponding operation, including shrouded keys discovered inside encrypted safes. A certificate is optional. When certificates are present, return the one that matches the key. Trust validation belongs to the caller.
