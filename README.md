# Cryptographic functional tests

Python 3.10+ · AES-128/GCM · Diffie–Hellman · X25519 · HKDF-SHA256 · BIP-340 Schnorr · SHA-256.

## Run (Kali Linux / WSL)

```bash
sudo apt update
sudo apt install -y python3 python3-venv
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python run_tests.py
```

The default run downloads public vector archives into `data/` when missing and
writes CSV, JSON and PNG files to a new timestamped directory under `results/`.
Run with `--out results/run01` to choose an empty output directory. A nonzero
exit code indicates a failed or skipped case or a runtime error.

```bash
# Download only
python vectors.py
# Run with no external downloads (embedded and generated cases only)
python run_tests.py --local-only
# Capture the console output
set -o pipefail
python run_tests.py --out results/run02 | tee run02.txt
```

If downloads are unavailable, download the three named source files from
`SOURCES.md` and place them, unchanged, in `data/`. Do not extract the ZIPs.

## Outputs

- `all_results.csv`: individual comparisons with expected / actual / PASS / FAIL / SKIP.
- `aes_results.csv`, `x25519_results.csv`, `schnorr_results.csv`,
  `sha256_results.csv`, `integrated_results.csv`: algorithm-specific results.
- `summary.csv`: counts by test group (negative cases rejected as expected are PASS).
- `sha256_avalanche.csv`, `sha256_statistics.csv`: bit-change measurements and statistics.
- `sha256_avalanche.png`, `standard_results.png`: plots generated from the CSV results.
- `sources.json`, `environment.json`: source URLs, file checksums and runtime metadata.

The pure Python Schnorr implementation is not constant-time. It is intended
for functional testing, not production cryptographic use. The integrated
test does not authenticate peer identities and is not a complete protocol.
