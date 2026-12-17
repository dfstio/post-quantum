# RFC 10073 test vector

`id-MLDSA87-ECDSA-P384-SHA512.json` is the vector of that algorithm from Appendix E of
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) (Composite ML-DSA): a public key, the same
key in a self-signed certificate (`x5c`), the private key raw and as PKCS #8, and two signatures
of the message `m`, one without a context and one with the context `ctx`. Every value is base64.

It was taken from the copy without line breaks that the RFC points to,
[lamps-wg/draft-composite-sigs](https://github.com/lamps-wg/draft-composite-sigs), commit
`f0627ab34acfe1aee0abce4bee91ed2b577eab76`, file `src/testvectors.json` (SHA-256
`a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0`), which holds the vectors of
all algorithms. Only the entries of the other algorithms were removed:

```sh
C=f0627ab34acfe1aee0abce4bee91ed2b577eab76
curl -sSfLO "https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/$C/src/testvectors.json"
jq '{m, ctx, tests: [.tests[] | select(.tcId == "id-MLDSA87-ECDSA-P384-SHA512")]}' testvectors.json \
  > id-MLDSA87-ECDSA-P384-SHA512.json
```

The result has SHA-256 `ea52a6726be2f9b34cf17ab50582c0366e54b93408365f36d5705af4cd1caa30`, which
the test harness (`src/testkit/composite.rs`) checks. Its values were compared with the text of
the RFC and are the same.

License: Revised BSD License, see `LICENSE` in this directory. This code was derived from IETF
RFC 10073. Please reproduce this note if possible.
