# Test vector sources

| File | Source | Selection |
| --- | --- | --- |
| gcmtestvectors.zip | [NIST CAVP GCM](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip) | AES-128, IV 96 bits, tag 128 bits; first 10 encryption, first 10 valid decryption, first 10 negative decryption vectors in source order |
| shabytetestvectors.zip | [NIST CAVP SHA](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip) | First 10 byte-aligned SHA256ShortMsg and first 10 SHA256LongMsg cases |
| test-vectors.csv | [BIP-340](https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv) | All rows, verification and signing when secret key provided |
| Embedded X25519 vectors | [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html#section-5.2), [section 6.1](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1) | Two direct vectors and one bilateral exchange |
| Embedded AES-128 vector | [FIPS 197](https://doi.org/10.6028/NIST.FIPS.197-upd1) | Known-answer single block |

Direct AES-GCM selection follows source order and can contain only empty
plaintext/AAD cases; generated roundtrip tests cover multiple nonempty sizes.
These selected vectors do not constitute formal CAVP validation.

Generated SHA-256 inputs: one 32-byte base (00 through 1f), with the first 100
bit positions flipped independently, least-significant bit first in each byte.
Other generated cases are explicitly identified as such in the output.
