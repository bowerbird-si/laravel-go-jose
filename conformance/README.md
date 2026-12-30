# Conformance

The [Rust twin](https://github.com/bowerbird-si/laravel-rust-jose/tree/main/conformance) owns the PHP generator. Run `scripts/kit parity sync` after updating the source commit in the parity matrix. Compare with `go test ./...`.

For a live exchange set `JOSE_EXCHANGE` to a private file produced by the owner's PHP exchange command and run `go test -count=1 -run TestExchange .`. Feed the resulting file with suffix `.go` back to PHP as described in the owner's conformance guide. Both files contain temporary test keys. Do not retain them.

The deterministic vectors use the RFC 7517 symmetric keys with RFC 7515 Appendix A.1, RFC 7516 Appendix A.3 and RFC 7797 section 4.2. Other cases cover RFC 7518 Appendix C, RFC 7520 section 4.4, RFC 7638 section 3.1 and RFC 8037 Appendix A.

## Key files

Run `sh conformance/key-files.sh` from the repository root with OpenSSL 3 and its legacy provider. It creates temporary keys, exercises the default and legacy PKCS#12 exports, and removes the files on exit.

## PBES2 exchange

Set `JOSE_TWIN` to an empty private temporary directory shared by both checkouts. Run the following in order, from each package root.

1. Go writes nine messages with `go test -count=1 -run TestPasswordExchange .`.
2. Rust reads the Go messages and writes its replies with `cargo test -p laravel-rust-jose-core --test coverage password_exchange`.
3. Go reads those replies with `JOSE_TWIN_READ=yes go test -count=1 -run TestPasswordExchange .`.

Remove the temporary directory after the run. The tests cover all three PBES2 algorithms in compact, flattened and general forms.
