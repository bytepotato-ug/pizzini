# SLH-DSA-SHA2-128s test vector

Produced with OpenSSL 4.1.0 (`openssl pkeyutl -sign -rawin -pkeyopt
context-string:pizzini-transparency-log-v1`) from a throwaway key that was
deleted right after signing. It is not the operator key.

- `public-key.hex`: 32-byte public key (PK.seed || PK.root)
- `message.hex`: the signing input of a transparency-log entry
  (`<canonical entry JSON>\n<signed_at>`)
- `signature.hex`: 7856-byte signature, context `pizzini-transparency-log-v1`

The crypto-core unit test checks that the Rust verifier accepts it, and
rejects it under another context, an empty context, a changed message and
a changed signature. A second, independent implementation (OpenSSL) made
the signature, so the vector also proves interoperability.
