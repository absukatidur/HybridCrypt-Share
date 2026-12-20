# HybridCrypt Share Architecture

```mermaid
flowchart LR
    A[Sender File + Ed25519 Priv] --> B[X25519 Ephemeral ECDH + HKDF-SHA256]
    B --> C[AES-256-GCM Wrap DEK]
    A --> D[AES-256-GCM Encrypt File + AAD]
    C --> E[Canonical Manifest + Ed25519 Signature]
    D --> E
    E --> F[Recipient: Verify Sig, Replay & Age Check]
    F --> G[Unwrap DEK, Decrypt & Verify SHA-256]
