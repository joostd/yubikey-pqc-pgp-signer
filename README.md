# yubikey-pqc-pgp-signer

Post-quantum OpenPGP signatures with **both halves of the key on a YubiKey**.

Implements [Sequoia](https://sequoia-pgp.org/)'s `crypto::Signer` over PKCS#11
so that an [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) algorithm 30
composite signature — `ML-DSA-65 + Ed25519` — is produced entirely on a
YubiKey's PIV applet. No secret key is ever held in software, including for the
certificate's own self-signatures.

There is no specification for post-quantum algorithms on an OpenPGP *card*.
That turns out not to matter: the keys live in the **PIV** applet, reached over
PKCS#11, and this signer assembles OpenPGP-format signatures from them.

## It needs no changes to Sequoia

`Signer::sign()` receives the already-computed digest, so Sequoia performs the
whole v6 hash construction — salt first, CRLF canonicalisation for text
signatures, the hashed subpacket area, the trailer. This crate only does two
`C_Sign` calls per signature and returns:

```rust
mpi::Signature::MLDSA65_Ed25519 { eddsa: Box<[u8; 64]>, mldsa: Box<[u8; 3309]> }
```

RFC 9980 §5.2.2 specifies **empty contexts** for both components, so plain
`CKM_ML_DSA` with no mechanism parameters is correct — no
`CK_SIGN_ADDITIONAL_CONTEXT` needed. (The analogous SSH composite,
`ssh-mldsa44-ed25519`, *does* require a non-empty ML-DSA context.)

## Requirements

A YubiKey whose PIV applet supports ML-DSA — at the time of writing, a
**Beta YubiKey PQC** (firmware 6.0.0-beta.0) — plus a PKCS#11 module that
exposes it, such as [Yubico/yubico-pkcs11](https://github.com/Yubico/yubico-pkcs11).

```bash
ykman piv keys generate -a ml-dsa65 9c /tmp/9c.pub   # CKA_ID 02
ykman piv keys generate -a ed25519  9a /tmp/9a.pub   # CKA_ID 01
```

CKA_ID maps to PIV slots: `01`=9A, `02`=9C, `03`=9D, `04`=9E, `19`=F9.

## Usage

```bash
cargo build

# public key only - no PIN needed, PKCS#11 public objects are readable unauthenticated
./target/debug/yk-pgp-sign --module /path/to/libykcs11.dylib \
    --message doc.txt --pubkey bare.pgp --print-key

# certificate + detached signature, signed on the token
PIV_PIN=<your-piv-pin> ./target/debug/yk-pgp-sign \
    --module /path/to/libykcs11.dylib \
    --message doc.txt --cert cert.pgp --sig doc.txt.sig

# verify with the reference implementation
sq verify --signer-file cert.pgp --signature-file doc.txt.sig doc.txt
```

```
Authenticated signature made by DAF25143...7922 (YubiKey PQ <pq@example.org>)
1 authenticated signature.
```

### Options

| flag | default | meaning |
|---|---|---|
| `--module` | *required* | PKCS#11 module |
| `--message` | *required* | document to sign |
| `--mldsa-id` | `02` | CKA_ID of the ML-DSA-65 key (PIV 9C) |
| `--ed25519-id` | `01` | CKA_ID of the Ed25519 key (PIV 9A) |
| `--userid` | `YubiKey PQ <pq@example.org>` | User ID for the certificate |
| `--created` | `1767225600` | key creation time, Unix seconds |
| `--cert` / `--sig` / `--pubkey` | `/tmp/...` | output paths |
| `--print-key` | — | write the key packet and exit, no PIN |

## Three things worth knowing

**The key creation time is pinned, deliberately.** An OpenPGP fingerprint
covers the creation time as well as the key material, so using `now()` would
mint a new identity on every run. Pinned, the certificate becomes a pure
function of the token: you can regenerate an identical certificate on any
machine with the key plugged in, with nothing to back up.

**Sequoia's ML-DSA needs three feature flags.** It is implemented *only* by the
`crypto-rust` backend — the default `crypto-nettle` returns
`UnsupportedPublicKeyAlgorithm` for algorithm 30 — and `crypto-rust` is
additionally gated behind `allow-experimental-crypto` and
`allow-variable-time-crypto`, which upstream documents as not production ready.
That caveat is weaker here than it reads, since no secret key is handled in
software, but it should be resolved before any real use.

**PIV slot 9C has PIN policy ALWAYS**, so the PIN is re-presented as a
context-specific login between `C_SignInit` and `C_Sign`. One PIN, several
signatures, no extra prompts.

## Status

This is a spike. It works end to end — certificate assembly, document
signing, and verification by `sq` 1.5.1 — but:

- the PIN is read from `PIV_PIN`; a real tool would prompt
- the certificate is minimal: one User ID, no subkeys, no expiry, no
  preferred-algorithm subpackets
- there is no encryption support. RFC 9980's ML-KEM-768+X25519 (algorithm 35)
  would go through Sequoia's `Decryptor` trait; the token supports
  `CKM_ML_KEM` (encapsulate *and* decapsulate) and `CKM_ECDH1_DERIVE`, so the
  primitives are there, but the composite KDF is not implemented
- inline (non-detached) signatures are untested

## Verification

Signatures were checked three ways: against an independent reimplementation of
the RFC 9980 construction, against `sq` 1.5.1, and by comparing the
certificate's two public halves with the token's own — the last being the only
check a software key cannot pass.

## Licence

Same terms as Sequoia (LGPL-2.0-or-later) unless stated otherwise.
