# qsignify wire format

`qsignify` keeps the on-disk shape of OpenBSD `signify(1)` — a base64 payload
behind an `untrusted comment:` line — but the payload is a post-quantum
ML-DSA signature. Public keys and signatures use the shared format below;
secret-key payloads are backend-specific.

Two algorithm tags are compared by the parser, mirroring signify's
`memcmp(buf, "Ed", 2)` check. The first byte is always `Q`, the second
selects the ML-DSA parameter set:

| tag | ML-DSA | NIST category | ML-DSA pub | ML-DSA sig |
|-----|--------|---------------|-----------:|-----------:|
| `Q2`| ML-DSA-44 (Dilithium2) | 2 | 1312 | 2420 |
| `Q3`| ML-DSA-65 (Dilithium3) | 3 | 1952 | 3309 |
| `Q5`| ML-DSA-87 (Dilithium5) | 5 | 2592 | 4627 |

All integers are big-endian. `keynum` is 8 random bytes used to bind a
signature to the public key it was produced for (identical to signify).

## Public key file

```
untrusted comment: <name> public key
base64( Q<p> || keynum[8] || mldsa_pub[PKLEN] )
```

## Secret key files

The Python reference currently stores its OpenSSL PKCS#8 private key
unencrypted:

```
untrusted comment: <name> secret key
base64( Q<p> || keynum[8] || u16 mldsa_pkcs8_len || mldsa_pkcs8_der )
```

The native implementation writes a passphrase-encrypted raw liboqs secret key:

```
untrusted comment: <name> secret key
base64( Q<p> || keynum[8] || "QSE1" || salt[16] || nonce[12] ||
        AES-256-GCM(mldsa_sk[SKLEN]) || tag[16] )
```

The KDF is scrypt with `N=131072`, `r=8`, and `p=1`; the GCM additional
authenticated data is `Q<p> || keynum || "QSE1" || salt`. New native keys use
this format. The native implementation also reads the earlier raw liboqs
format (`Q<p> || keynum || mldsa_sk`) for compatibility and warns when it does.

## Signature file

```
untrusted comment: verify with <name>.pub
base64( Q<p> || keynum[8] || mldsa_sig[SIGLEN] )
```

There is no second "global" signature (that is a minisign feature, not
signify). The ML-DSA signature is computed over the raw message using
FIPS 204 `ML-DSA.Sign`.

## Verification rule

```
accept  iff  keynum(pub) == keynum(sig)  AND
             pkalg(pub)  == pkalg(sig)   AND
             ML-DSA.Verify(mldsa_pub, msg, mldsa_sig)
```

Because ML-DSA is a NIST-standardized algorithm, a verifier built on any
FIPS 204 implementation (OpenSSL 3.5, liboqs `dilithium*`, BouncyCastle
`MLDSASigner`) interoperates as long as the raw key/signature bytes are
reassembled from the file format above.

## Interop notes

* **liboqs** calls ML-DSA-44/65/87 `Dilithium2/3/5` and exposes raw
  `OQS_SIG` public keys and signatures — byte-identical to the values here.
* **OpenSSL 3.5** exposes `ML-DSA-44/65/87` (default provider). Its DER
  SPKI/SCPI wrappers are stripped/rebuilt by the reference tool; only the raw
  payloads live in the qsignify files.
* **BouncyCastle** (1.79+) exposes
  `org.bouncycastle.pqc.crypto.mldsa.MLDSASigner`. See `java/` for a verifier
  that consumes qsignify files.
