# HybridCrypt Share

Local-first encrypted file sharing prototype (`v1.0.0`).

HybridCrypt Share lets a sender encrypt and sign a file into a self-contained
JSON package (`.pkg.json`) for a designated recipient and lets the recipient
verify sender authenticity, replay bounds, and payload integrity offline. Each
package binds the file digest, sender/recipient identifiers, timestamp,
package ID, ephemeral X25519 key agreement parameters, wrapped DEK, and
authenticated ciphertext into a canonical signed manifest.

- Repository: https://github.com/absukatidur/HybridCrypt-Share
- Release tag: `v1.0.0` (Final commit: `[ISI_COMMIT_HASH_SETELAH_PUSH]`)
- Conference paper: submitted separately via SPADA University of Mataram (`FinalProject_F1D02420076.pdf`)

---

## Academic Metadata

- Course: Cryptography and Information Security (`MKL1304132`)
- Assignment: Individual Final Project (RTM5, Topic 3: Secure File Sharing System)
- Student: Muhammad Andika Azkiya (Student ID / NIM: `F1D02420076`)
- Institution: Department of Informatics Engineering, Faculty of Engineering, University of Mataram
- Lecturers: Heri Wijayanto, S.T., M.T., Ph.D.; Ahmad Zafrullah Mardiansyah, S.T., M.Eng.

---

## Objectives

1. Design and implement a hybrid encrypted file sharing prototype using vetted
   modern cryptographic primitives from the Python `cryptography` library.
2. Combine ephemeral key agreement, authenticated encryption, and digital
   signatures so confidentiality, recipient binding, sender authenticity, and
   tamper detection are enforced together.
3. Support basic anti-replay validation via package ID tracking and optional
   maximum age checks during decryption.
4. Evaluate functional correctness, negative security scenarios, and multi-size
   encryption/decryption performance with reproducible test artifacts.

---

## Threat Model

HybridCrypt Share assumes an untrusted storage/transfer channel (e.g., email,
cloud drive, or USB transfer) where adversaries may intercept, inspect, alter,
or replay `.pkg.json` packages, while sender and recipient endpoints are
assumed trusted during local execution.

| Threat / Attack Vector | Security Requirement | Cryptographic Mitigation |
|---|---|---|
| Passive eavesdropping on `.pkg.json` | Confidentiality & forward secrecy per package | Ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM (256-bit DEK) |
| Ciphertext or authentication tag tampering | Payload integrity | AES-256-GCM 128-bit authentication tag + SHA-256 plaintext verification |
| Metadata manipulation (`sender_id`, `recipient_id`, `timestamp`) | Manifest integrity & context binding | Ed25519 signature over canonical JSON + AES-GCM AAD (`package_id\|filename\|timestamp`) & HKDF `info` (`sender->recipient`) |
| Sender impersonation / spoofing | Sender authenticity & non-repudiation | Ed25519 digital signature verified against sender's public key |
| Unauthorized recipient decryption | Recipient access binding | DEK wrapped using KEK derived from recipient's specific X25519 public key |
| Package replay / stale package injection | Freshness & replay resistance | Unique `package_id` tracking (`seen_package_ids`) and `max_age_sec` timestamp validation |

---

## Features

- Ephemeral **X25519** key exchange with **HKDF-SHA256** key derivation for
  per-package Data Encryption Key (DEK) wrapping.
- **AES-256-GCM** authenticated encryption for both the wrapped DEK (with
  context binding `info`) and the file payload (with AAD binding `package_id`,
  `filename`, and `timestamp`).
- **Ed25519** digital signatures over the canonical manifest JSON (excluding
  `signature_b64`) to authenticate the sender and detect metadata tampering.
- **SHA-256** plaintext digest verification to double-check recovered file
  integrity.
- Optional in-memory `seen_package_ids` replay detection and `max_age_sec`
  staleness checks.
- CLI (`src/cli.py`) supporting keypair generation, encryption, decryption, and
  controlled CSV benchmarking.

---

## Cryptographic Algorithms and Parameters

| Mechanism | Standard / Basis | Parameters in HybridCrypt Share | Nonce / Salt Handling | Security Role |
|---|---|---|---|---|
| AES-256-GCM | NIST SP 800-38D | 256-bit key, 96-bit (12-byte) nonce, 128-bit auth tag | Fresh `os.urandom(12)` per DEK wrap and per file encryption | Authenticated encryption for file payload and wrapped DEK |
| X25519 | RFC 7748 | Curve25519 ECDH, 32-byte keys | Fresh ephemeral keypair generated per package | Forward-leaning key agreement with recipient public key |
| HKDF-SHA256 | RFC 5869 | 32-byte (256-bit) KEK output, SHA-256 | Fresh 16-byte `os.urandom` salt + `file-share\|sender->recipient` info | Derives Key Encryption Key (KEK) from shared secret |
| Ed25519 | RFC 8032 | Curve25519 signing, 32-byte keys, 64-byte signature | Deterministic RFC 8032 signing | Sender authentication and canonical manifest integrity |
| SHA-256 | FIPS 180-4 | 256-bit hex digest | N/A (deterministic hash) | Plaintext digest verification and HKDF hash function |

---

## Architecture and Data Flow

![HybridCrypt Share Architecture](docs/architecture_diagram.jpeg)

Encryption and decryption execute across four stages:

1. **Key exchange & KEK derivation**: The sender generates an ephemeral
   X25519 keypair, computes a shared secret against the recipient's X25519
   public key, and derives a 32-byte KEK via HKDF-SHA256.
2. **DEK wrapping**: A random 256-bit DEK is encrypted with AES-256-GCM under
   the KEK using `sender_id->recipient_id` context binding.
3. **Payload encryption & signing**: The file is encrypted with AES-256-GCM
   using AAD (`package_id|filename|timestamp`), packaged into JSON, and signed
   with the sender's Ed25519 private key.
4. **Verification & decryption**: The recipient verifies the Ed25519
   signature, checks replay/expiration policy, unwraps the DEK, decrypts the
   ciphertext, and confirms the SHA-256 digest before writing output.

---

## Prerequisites

- Python 3.10 or newer (configured for Windows PowerShell workflows).
- `pip` for installing dependencies from `requirements.txt`.
- Runtime & test packages: `cryptography>=42.0.0`, `pytest>=8.0.0`.

---

## Installation

```powershell
git clone https://github.com/absukatidur/HybridCrypt-Share.git
cd HybridCrypt-Share
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

---

## Configuration

Copy `.env.example` to `.env` for local runs. Never commit `.env`, real
credentials, or `*.pem` / `*.key` private key files.

- `KEY_STORE_DIR`: Directory for demo keypairs (default: `./keys_demo`).
- `DEFAULT_REPLAY_WINDOW_SEC`: Default maximum package age window in seconds
  (default: `3600`).

```powershell
Copy-Item .env.example .env
```

Keystore layout generated by `keygen`:

```text
keys_demo/
└── <user_id>/
    ├── x25519_private.pem
    ├── x25519_public.pem
    ├── ed25519_private.pem
    └── ed25519_public.pem
```

---

## User Manual

### 1. Generate Keypairs for Sender and Recipient

```powershell
python -m src.cli keygen --out .\keys_demo --user alice
python -m src.cli keygen --out .\keys_demo --user bob
```

### 2. Encrypt and Sign a File

```powershell
python -m src.cli encrypt `
  --in .\examples\sample.txt `
  --out .\results\sample.pkg.json `
  --sender-id alice `
  --recipient-id bob `
  --sender-ed-priv .\keys_demo\alice\ed25519_private.pem `
  --recipient-x-pub .\keys_demo\bob\x25519_public.pem
```

### 3. Verify and Decrypt a Package

```powershell
python -m src.cli decrypt `
  --in .\results\sample.pkg.json `
  --out .\results\sample_recovered.txt `
  --recipient-x-priv .\keys_demo\bob\x25519_private.pem `
  --sender-ed-pub .\keys_demo\alice\ed25519_public.pem `
  --max-age 3600
```

### 4. Run Benchmarks

```powershell
python -m src.cli benchmark --sizes-kb 1 64 512 2048 --repeats 5 --out-csv results\benchmark.csv
```

---

## Testing, Security Evaluation, and Benchmarks

### Test Environment

- **OS:** Windows 11 (64-bit)
- **Processor:** `[ISI_CPU_ANDA, misal: AMD Ryzen 5 / Intel Core i5]`
- **RAM:** `[ISI_RAM_ANDA, misal: 8 GB / 16 GB]`
- **Python & Library Versions:** `[ISI_HASIL_CEK_VERSI, misal: Python 3.12.x, cryptography 43.0.x, pytest 8.x.x]`

### Reproducing Automated Tests

```powershell
python -m pytest -v | Tee-Object -FilePath results\test_results.txt
```

### Security & Functional Test Matrix (`tests/test_system.py`)

| Test Case | Input / Attack Scenario | Expected Outcome | Status |
|---|---|---|---|
| Normal encrypt & decrypt | Valid keys, fresh `package_id`, valid timestamp | Signature verified, DEK unwrapped, recovered SHA-256 matches original | PASS |
| Wrong recipient key | Decryption attempted with unauthorized X25519 private key | Rejected safely (`ValueError` / AEAD tag failure) | PASS |
| Ciphertext tampering | 1-bit modification in Base64 ciphertext payload | Rejected safely (`ValueError` / AES-GCM tag mismatch) | PASS |
| Manifest metadata tampering | Altered `sender_id` or `recipient_id` in `.pkg.json` | Rejected safely (`ValueError` / Ed25519 signature invalid) | PASS |
| Replay attack | Resubmitting a previously processed `package_id` | Rejected safely (`ValueError` / duplicate package ID detected) | PASS |

*(Full execution logs are saved in `results/test_results.txt`, and multi-size benchmark metrics across 1 KB, 64 KB, 512 KB, and 2048 KB with 5 repetitions are recorded in `results/benchmark.csv`.)*

---

## Limitations

HybridCrypt Share is an academic prototype rather than a production file
sharing platform:

- **Unencrypted PEM private keys in `key_manager.py`**: Keys are exported with
  `NoEncryption()` for CLI simplicity; production deployments require
  passphrase/KMS-protected storage and strict ACLs.
- **No PKI / Certificate Authority**: Public key authenticity relies on manual
  out-of-band distribution rather than X.509 chains or pinned trust stores.
- **Ephemeral in-memory replay tracking**: `seen_package_ids` is not persisted
  across separate CLI invocations; restarts cannot block previously seen IDs.
- **Full-file memory buffering**: `read_bytes()` loads payloads into memory
  instead of chunked streaming, limiting suitability for very large files.
- **Clock dependency for `max_age_sec`**: Expiration checks rely on local wall
  clock synchronization and do not use a trusted timestamp authority.

---

## Repository Layout

```text
.
├── README.md
├── requirements.txt
├── .gitignore
├── .env.example
├── src/
│   ├── __init__.py
│   ├── key_manager.py
│   ├── crypto_engine.py
│   └── cli.py
├── tests/
│   └── test_system.py
├── docs/
│   ├── architecture.md
│   └── architecture_diagram.jpeg
├── examples/
│   └── sample.txt
└── results/
    ├── sample.pkg.json
    ├── sample_recovered.txt
    ├── test_results.txt
    └── benchmark.csv
```

---

## AI Assistance Disclosure

In accordance with the course academic integrity policy, this project was
scoped and directed by the author (Muhammad Andika Azkiya, `F1D02420076`) for
Cryptography and Information Security (`MKL1304132`). An AI assistant was used
as a supplementary aid for drafting initial code structure, test scaffolding,
and documentation formatting. All source code, cryptographic parameters, test
executions, benchmark measurements, and final deliverables were reviewed,
verified, and owned by the author.

---

## License

Academic coursework for Cryptography and Information Security, University of
Mataram. Redistribution outside academic evaluation is not granted unless
explicitly stated by the author.