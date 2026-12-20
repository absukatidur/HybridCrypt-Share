# HybridCrypt Share System Architecture

1. **Key Agreement & KEK Derivation**: Sender generates an ephemeral X25519 keypair, derives a shared secret with recipient's static X25519 public key, and derives a 256-bit Key Encryption Key (KEK) using HKDF-SHA256 (`info = "file-share|<sender_id>-><recipient_id>"`).
2. **DEK Wrapping**: A random 256-bit Data Encryption Key (DEK) is wrapped using AES-256-GCM under the KEK.
3. **Payload Encryption & Manifest Signing**: File bytes are encrypted using AES-256-GCM under the DEK with AAD (`"<package_id>|<filename>|<timestamp>"`). The canonical JSON manifest is signed using the sender's Ed25519 private key.
4. **Verification & Decryption**: Recipient verifies the Ed25519 signature first, validates freshness (`max_age_sec`) and replay cache (`seen_package_ids`), unwraps the DEK, decrypts the payload, and verifies the SHA-256 plaintext digest.