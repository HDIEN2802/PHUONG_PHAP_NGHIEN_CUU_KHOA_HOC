"""Functional cryptographic tests with per-case CSV output."""

import argparse
import csv
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
from collections import Counter
from pathlib import Path

import cryptography
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import schnorr
import vectors


FIELDS = ["group", "algorithm", "source", "file", "vector_id", "test",
          "expected", "actual", "status", "reason", "input_bytes", "output_bytes"]
STANDARD_GROUPS = ["aes_gcm_nist", "x25519_rfc", "schnorr_bip340", "sha256_nist"]


class Results:
    def __init__(self):
        self.rows = []

    def check(self, group, algorithm, source, file, vector_id, test,
              expected, function, input_bytes="", output_bytes=""):
        try:
            actual = function()
            status = "PASS" if actual == expected else "FAIL"
            reason = "" if status == "PASS" else "actual differs from expected"
        except Exception as exc:
            actual = type(exc).__name__
            status = "FAIL"
            reason = str(exc)
        self.rows.append(dict(zip(FIELDS, [
            group, algorithm, source, file, vector_id, test, expected, actual,
            status, reason, input_bytes, output_bytes
        ])))

    def skip(self, group, algorithm, source, file, vector_id, test, reason):
        self.rows.append(dict(zip(FIELDS, [
            group, algorithm, source, file, vector_id, test, "", "", "SKIP",
            reason, "", ""
        ])))

    def counts(self, group):
        return Counter(row["status"] for row in self.rows if row["group"] == group)


def write_csv(path, fields, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def unhex(value):
    return bytes.fromhex(value)


def flip(data):
    return bytes([data[0] ^ 1]) + data[1:]


def rejected(key, nonce, ciphertext, aad):
    try:
        AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        return "InvalidTag"
    return "Accepted"


def validate_gcm(results, data_dir):
    for filename, operation, invalid in [
        (vectors.GCM_ENCRYPT, "encrypt", False),
        (vectors.GCM_DECRYPT, "decrypt_valid", False),
        (vectors.GCM_DECRYPT, "decrypt_invalid", True),
    ]:
        rows = vectors.parse_rsp(vectors.archive_member(
            data_dir / "gcmtestvectors.zip", filename))
        selected = 0
        for row in rows:
            if any(row.get(k) != v for k, v in {
                "Keylen": "128", "IVlen": "96", "Taglen": "128"
            }.items()):
                continue
            if bool(row.get("FAIL")) != invalid:
                continue
            key, nonce, aad = (unhex(row[k]) for k in ("Key", "IV", "AAD"))
            ciphertext = unhex(row["CT"]) + unhex(row["Tag"])
            plaintext = unhex(row.get("PT", ""))
            case_id = (f"PTlen={row['PTlen']};AADlen={row['AADlen']};"
                       f"Count={row['Count']}")
            if operation == "encrypt":
                expected = ciphertext.hex()
                fn = lambda: AESGCM(key).encrypt(nonce, plaintext, aad).hex()
            elif invalid:
                expected = "InvalidTag"
                fn = lambda: rejected(key, nonce, ciphertext, aad)
            else:
                expected = plaintext.hex()
                fn = lambda: AESGCM(key).decrypt(nonce, ciphertext, aad).hex()
            results.check("aes_gcm_nist", "AES-GCM", "NIST CAVP", filename,
                          case_id, operation, expected, fn, int(row["PTlen"]) // 8)
            selected += 1
            if selected == 10:
                break
        if selected != 10:
            results.skip("aes_gcm_nist", "AES-GCM", "NIST CAVP", filename,
                         "selection", operation, f"Selected {selected} of 10 cases")


def public_bytes(private):
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def exchange(private_hex, point_hex):
    key = x25519.X25519PrivateKey.from_private_bytes(unhex(private_hex))
    peer = x25519.X25519PublicKey.from_public_bytes(unhex(point_hex))
    return key.exchange(peer).hex()


def validate_x25519(results):
    # RFC 7748, section 5.2 (direct X25519 vectors).
    cases = [
        ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
         "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
        ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
         "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
         "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
    ]
    for i, (scalar, point, expected) in enumerate(cases, 1):
        results.check("x25519_rfc", "X25519", "RFC 7748", "Section 5.2",
                      str(i), "scalar multiplication", expected,
                      lambda: exchange(scalar, point))
    # RFC 7748, section 6.1 (public keys and both shared secrets).
    alice = x25519.X25519PrivateKey.from_private_bytes(unhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
    bob = x25519.X25519PrivateKey.from_private_bytes(unhex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
    secret = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    expected = "|".join([
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        secret, secret
    ])
    results.check("x25519_rfc", "X25519", "RFC 7748", "Section 6.1",
                  "exchange", "public keys and shared secrets", expected,
                  lambda: "|".join([
                      public_bytes(alice).hex(), public_bytes(bob).hex(),
                      alice.exchange(bob.public_key()).hex(),
                      bob.exchange(alice.public_key()).hex()
                  ]))


def validate_schnorr(results, data_dir):
    filename = "test-vectors.csv"
    with (data_dir / filename).open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            case_id = row["index"]
            verify_expected = row["verification result"].strip().upper()
            if verify_expected not in ("TRUE", "FALSE"):
                results.skip("schnorr_bip340", "Schnorr", "BIP-340", filename,
                             case_id, "verify", "Unrecognized verification field")
                continue
            public_key = unhex(row["public key"])
            msg = unhex(row["message"])
            signature = unhex(row["signature"])
            private_hex = row["secret key"]
            # One result per CSV vector; signing is also checked when specified.
            expected = verify_expected
            if private_hex:
                expected += "|" + public_key.hex() + "|" + signature.hex()

            def actual():
                value = str(schnorr.verify(public_key, msg, signature)).upper()
                if private_hex:
                    pk, sig = schnorr.sign(unhex(private_hex), msg, unhex(row["aux_rand"]))
                    value += "|" + pk.hex() + "|" + sig.hex()
                return value

            results.check("schnorr_bip340", "Schnorr", "BIP-340", filename,
                          case_id, "verify+sign" if private_hex else "verify",
                          expected, actual, len(msg))


def validate_sha(results, data_dir):
    for filename in (vectors.SHA_SHORT, vectors.SHA_LONG):
        rows = vectors.parse_rsp(vectors.archive_member(
            data_dir / "shabytetestvectors.zip", filename))
        selected = 0
        for row in rows:
            length = int(row["Len"])
            if length % 8:
                continue
            msg = b"" if length == 0 else unhex(row["Msg"])
            case_id = f"row={selected};Len={length}"

            def actual_digest():
                if len(msg) != length // 8:
                    raise ValueError("Msg length does not match Len")
                return hashlib.sha256(msg).hexdigest()

            results.check("sha256_nist", "SHA-256", "NIST CAVP", filename,
                          case_id, "hash", row["MD"].lower(), actual_digest, length // 8)
            selected += 1
            if selected == 10:
                break
        if selected != 10:
            results.skip("sha256_nist", "SHA-256", "NIST CAVP", filename,
                         "selection", "hash", f"Selected {selected} of 10 cases")


def run_aes_samples(results):
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    message = bytes.fromhex("00112233445566778899aabbccddeeff")

    def encrypt_block():
        encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return (encryptor.update(message) + encryptor.finalize()).hex()

    results.check("aes128_fips", "AES-128", "FIPS 197", "known-answer",
                  "1", "single block", "69c4e0d86a7b0430d8cdb78070b4c55a",
                  encrypt_block, 16, 16)
    for size in (0, 16, 1024, 65536, 1048576):
        message = (bytes(range(256)) * ((size + 255) // 256))[:size]
        for trial in range(4):
            key = AESGCM.generate_key(bit_length=128)
            nonce = os.urandom(12)
            aad = b"LAB"
            ciphertext = AESGCM(key).encrypt(nonce, message, aad)
            case_id = f"bytes={size};trial={trial + 1}"
            results.check("aes_gcm_generated", "AES-GCM", "generated", "",
                          case_id, "roundtrip", True,
                          lambda: AESGCM(key).decrypt(nonce, ciphertext, aad) == message,
                          size, len(ciphertext))
            altered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
            results.check("aes_gcm_generated", "AES-GCM", "generated", "",
                          case_id, "tampered tag", "InvalidTag",
                          lambda: rejected(key, nonce, altered, aad), size, len(ciphertext))


def derive(secret, salt=None, info=b"crypto-lab"):
    return HKDF(algorithm=hashes.SHA256(), length=16, salt=salt, info=info).derive(secret)


def run_key_samples(results):
    p, g, a, b = 23, 5, 6, 15
    A, B = pow(g, a, p), pow(g, b, p)
    results.check("dh_demo", "Diffie-Hellman", "generated", "", "1",
                  "public values and shared secrets", "8|19|2|2",
                  lambda: f"{A}|{B}|{pow(B, a, p)}|{pow(A, b, p)}")
    for i in range(1, 21):
        alice = x25519.X25519PrivateKey.generate()
        bob = x25519.X25519PrivateKey.generate()
        sa = alice.exchange(bob.public_key())
        sb = bob.exchange(alice.public_key())
        results.check("x25519_generated", "X25519+HKDF", "generated", "", str(i),
                      "same secret and derived key", True,
                      lambda: sa == sb and derive(sa) == derive(sb))
        msg = hashlib.sha256(b"lab" + (i - 1).to_bytes(32, "big")).digest()
        key = (i + 2).to_bytes(32, "big")
        pk, sig = schnorr.sign(key, msg, bytes(32))
        results.check("schnorr_generated", "Schnorr", "generated", "", str(i),
                      "valid signature", True, lambda: schnorr.verify(pk, msg, sig))
        results.check("schnorr_generated", "Schnorr", "generated", "", str(i),
                      "modified message", False, lambda: schnorr.verify(pk, flip(msg), sig))


def run_sha_samples(results, out_dir):
    results.check("sha256_known", "SHA-256", "known answer", "", "abc", "hash",
                  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                  lambda: hashlib.sha256(b"abc").hexdigest(), 3)
    base = bytes(range(32))
    original = hashlib.sha256(base).digest()
    rows = []
    for j in range(100):
        modified = bytearray(base)
        modified[j // 8] ^= 1 << (j % 8)
        digest = hashlib.sha256(modified).digest()
        hamming = sum((a ^ b).bit_count() for a, b in zip(original, digest))
        rows.append({"bit_index": j, "original_hex": base.hex(),
                     "modified_hex": modified.hex(), "original_hash": original.hex(),
                     "modified_hash": digest.hex(), "hamming_distance": hamming,
                     "changed_percent": round(hamming / 256 * 100, 6)})
    path = out_dir / "sha256_avalanche.csv"
    write_csv(path, list(rows[0]), rows)
    return path


def run_integrated(results):
    for i in range(20):
        alice = x25519.X25519PrivateKey.generate()
        bob = x25519.X25519PrivateKey.generate()
        sa, sb = alice.exchange(bob.public_key()), bob.exchange(alice.public_key())
        salt = os.urandom(32)
        ka, kb = derive(sa, salt, b"LAB-A-to-B"), derive(sb, salt, b"LAB-A-to-B")
        alternate = derive(sa, salt, b"LAB-B-to-A")
        nonce, msg, aad = os.urandom(12), bytes(range(64)), b"LAB|v1|" + i.to_bytes(4, "big")
        ct = AESGCM(ka).encrypt(nonce, msg, aad)

        def check(test, expected, fn):
            results.check("integrated", "X25519+HKDF+AES-GCM", "generated", "",
                          str(i + 1), test, expected, fn, len(msg), len(ct))

        check("matching derived keys", True, lambda: ka == kb)
        check("different info labels", True, lambda: ka != alternate)
        check("roundtrip", True, lambda: AESGCM(kb).decrypt(nonce, ct, aad) == msg)
        for name, key, iv, ciphertext, header in [
            ("modified AAD", kb, nonce, ct, flip(aad)),
            ("modified nonce", kb, flip(nonce), ct, aad),
            ("modified ciphertext", kb, nonce, flip(ct), aad),
            ("wrong key", flip(kb), nonce, ct, aad),
        ]:
            check(name, "InvalidTag", lambda: rejected(key, iv, ciphertext, header))


def avalanche_plot(path, out_dir):
    # Plot and calculate statistics from the actual exported CSV.
    with path.open(newline="", encoding="utf-8") as handle:
        values = [int(row["hamming_distance"]) for row in csv.DictReader(handle)]
    metrics = {"samples": len(values), "min_bits": min(values), "max_bits": max(values),
               "mean_bits": statistics.mean(values), "sample_stdev": statistics.stdev(values),
               "mean_percent": statistics.mean(values) / 256 * 100}
    write_csv(out_dir / "sha256_statistics.csv", list(metrics), [metrics])
    fig, ax = plt.subplots(figsize=(7.5, 4.1))
    ax.hist(values, bins=range(min(values), max(values) + 6, 5),
            color="white", edgecolor="black")
    ax.axvline(128, color="black", linestyle="--", linewidth=1.3, label="128 bits (50%)")
    ax.set(xlabel="Changed bits", ylabel="Frequency", title="SHA-256 avalanche effect")
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out_dir / "sha256_avalanche.png", dpi=220)
    plt.close(fig)
    return metrics


def summarize(results, out_dir, avalanche_path):
    write_csv(out_dir / "all_results.csv", FIELDS, results.rows)
    for prefix, groups in {
        "aes": ["aes_gcm_nist", "aes128_fips", "aes_gcm_generated"],
        "x25519": ["x25519_rfc", "dh_demo", "x25519_generated"],
        "schnorr": ["schnorr_bip340", "schnorr_generated"],
        "sha256": ["sha256_nist", "sha256_known"],
        "integrated": ["integrated"],
    }.items():
        write_csv(out_dir / f"{prefix}_results.csv", FIELDS,
                  [row for row in results.rows if row["group"] in groups])
    groups = list(dict.fromkeys(row["group"] for row in results.rows))
    summary = []
    for group in groups:
        count = results.counts(group)
        denominator = count["PASS"] + count["FAIL"]
        summary.append({"group": group, "pass": count["PASS"], "fail": count["FAIL"],
                        "skip": count["SKIP"], "pass_rate_pct":
                            round(count["PASS"] / denominator * 100, 4) if denominator else ""})
    write_csv(out_dir / "summary.csv", list(summary[0]), summary)
    print(f"{'Group':25} {'PASS':>6} {'FAIL':>6} {'SKIP':>6}")
    for row in summary:
        print(f"{row['group']:25} {row['pass']:6} {row['fail']:6} {row['skip']:6}")
    metrics = avalanche_plot(avalanche_path, out_dir)
    print(f"SHA-256 avalanche: n={metrics['samples']}, min={metrics['min_bits']}, "
          f"max={metrics['max_bits']}, mean={metrics['mean_bits']:.2f}, "
          f"sample std={metrics['sample_stdev']:.2f}, "
          f"changed={metrics['mean_percent']:.2f}%")
    # A vector rejected as expected is PASS, not FAIL.
    with (out_dir / "summary.csv").open(newline="", encoding="utf-8") as handle:
        standard = [row for row in csv.DictReader(handle) if row["group"] in STANDARD_GROUPS]
    if standard:
        fig, ax = plt.subplots(figsize=(8, 4.2))
        x = list(range(len(standard)))
        width = 0.24
        for offset, field, hatch in [(-width, "pass", ""), (0, "fail", "//"),
                                     (width, "skip", "xx")]:
            values = [int(row[field]) for row in standard]
            bars = ax.bar([i + offset for i in x], values, width, label=field.upper(),
                          color="white", edgecolor="black", hatch=hatch)
            ax.bar_label(bars, padding=2, fontsize=9)
        labels = {"aes_gcm_nist": "AES-GCM", "x25519_rfc": "X25519",
                  "schnorr_bip340": "Schnorr", "sha256_nist": "SHA-256"}
        ax.set_xticks(x, [labels[row["group"]] for row in standard])
        ax.set_ylabel("Test cases")
        ax.set_title("Standard vector tests")
        ax.set_ylim(0, max(int(row["pass"]) + int(row["fail"]) + int(row["skip"])
                          for row in standard) * 1.18 + 1)
        ax.legend(frameon=False)
        fig.tight_layout()
        fig.savefig(out_dir / "standard_results.png", dpi=220)
        plt.close(fig)
    return any(row["fail"] or row["skip"] for row in summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("data"))
    parser.add_argument("--out", type=Path, default=None,
                        help="New output directory (default: timestamped results directory)")
    parser.add_argument("--refresh", action="store_true", help="Redownload vector archives")
    parser.add_argument("--local-only", action="store_true",
                        help="Run embedded and generated cases, without downloading datasets")
    args = parser.parse_args()
    out_dir = args.out or Path("results") / vectors.utc_now().replace(":", "-")
    if out_dir.exists() and any(out_dir.iterdir()):
        parser.error(f"Output directory must be empty: {out_dir}")
    if args.refresh and args.local_only:
        parser.error("--refresh conflicts with --local-only")
    if not args.local_only:
        vectors.obtain(args.data_dir, args.refresh)
        manifest = vectors.source_manifest(args.data_dir)
    else:
        manifest = [{"file": "RFC 7748", "url": vectors.RFC_URL,
                     "representation": "embedded vectors"}]
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sources.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True,
                                text=True, check=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        commit = None
    metadata = {"started_utc": vectors.utc_now(), "platform": platform.platform(),
                "python": platform.python_version(), "cryptography": cryptography.__version__,
                "matplotlib": matplotlib.__version__, "git_commit": commit,
                "local_only": args.local_only}
    print(json.dumps(metadata, indent=2))
    results = Results()
    if not args.local_only:
        validate_gcm(results, args.data_dir)
        validate_schnorr(results, args.data_dir)
        validate_sha(results, args.data_dir)
    validate_x25519(results)
    run_aes_samples(results)
    run_key_samples(results)
    avalanche_path = run_sha_samples(results, out_dir)
    run_integrated(results)
    incomplete = summarize(results, out_dir, avalanche_path)
    metadata["finished_utc"] = vectors.utc_now()
    (out_dir / "environment.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Results: {out_dir.resolve()}")
    return 1 if incomplete else 0


if __name__ == "__main__":
    sys.exit(main())
