"""Core hybrid cryptographic engine for authenticated encrypted file sharing."""

import base64
import hashlib
import json
import os
import time
import uuid
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data_str: str) -> bytes:
    try:
        return base64.b64decode(data_str.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Invalid Base64 encoding in package field.") from exc


def _canonical_manifest_bytes(package: dict[str, Any]) -> bytes:
    """Serialize manifest deterministically excluding signature_b64."""
    unsigned = {k: v for k, v in package.items() if k != "signature_b64"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _derive_kek(
    shared_secret: bytes,
    salt: bytes,
    sender_id: str,
    recipient_id: str,
) -> bytes:
    info = f"file-share|{sender_id}->{recipient_id}".encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    )
    return hkdf.derive(shared_secret)


def encrypt_package(
    plaintext: bytes,
    filename: str,
    sender_id: str,
    recipient_id: str,
    sender_ed_priv: ed25519.Ed25519PrivateKey,
    recipient_x_pub: x25519.X25519PublicKey,
    timestamp: int | None = None,
) -> dict[str, Any]:
    """Encrypt and sign file bytes into a self-contained JSON manifest."""
    package_id = str(uuid.uuid4())
    ts = int(time.time()) if timestamp is None else int(timestamp)
    plaintext_sha256 = hashlib.sha256(plaintext).hexdigest()

    # 1. Ephemeral X25519 key agreement & HKDF-SHA256 KEK derivation
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared_secret = eph_priv.exchange(recipient_x_pub)
    hkdf_salt = os.urandom(16)
    kek = _derive_kek(shared_secret, hkdf_salt, sender_id, recipient_id)

    # 2. Generate random 256-bit DEK and wrap with AES-256-GCM under KEK
    dek = os.urandom(32)
    wrap_nonce = os.urandom(12)
    wrap_aad = f"dek-wrap|{package_id}|{sender_id}->{recipient_id}".encode("utf-8")
    wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, wrap_aad)

    # 3. Encrypt file payload with AES-256-GCM under DEK with metadata AAD
    payload_nonce = os.urandom(12)
    payload_aad = f"{package_id}|{filename}|{ts}".encode("utf-8")
    ciphertext = AESGCM(dek).encrypt(payload_nonce, plaintext, payload_aad)

    package: dict[str, Any] = {
        "version": "1.0.0",
        "package_id": package_id,
        "timestamp": ts,
        "sender_id": sender_id,
        "recipient_id": recipient_id,
        "filename": filename,
        "plaintext_sha256": plaintext_sha256,
        "kex": {
            "algorithm": "X25519-HKDF-SHA256",
            "ephemeral_pub_b64": _b64e(eph_pub_raw),
            "hkdf_salt_b64": _b64e(hkdf_salt),
        },
        "key_wrap": {
            "algorithm": "AES-256-GCM",
            "nonce_b64": _b64e(wrap_nonce),
            "wrapped_dek_b64": _b64e(wrapped_dek),
        },
        "payload": {
            "algorithm": "AES-256-GCM",
            "nonce_b64": _b64e(payload_nonce),
            "ciphertext_b64": _b64e(ciphertext),
        },
    }

    # 4. Sign canonical manifest with sender's Ed25519 private key
    canonical_bytes = _canonical_manifest_bytes(package)
    signature = sender_ed_priv.sign(canonical_bytes)
    package["signature_b64"] = _b64e(signature)

    return package


def decrypt_package(
    package: dict[str, Any],
    recipient_x_priv: x25519.X25519PrivateKey,
    sender_ed_pub: ed25519.Ed25519PublicKey,
    seen_package_ids: set[str] | None = None,
    max_age_sec: int | None = 3600,
    now_ts: int | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Verify authenticity, replay/age policy, unwrap DEK, and decrypt payload."""
    required_top = {
        "version",
        "package_id",
        "timestamp",
        "sender_id",
        "recipient_id",
        "filename",
        "plaintext_sha256",
        "kex",
        "key_wrap",
        "payload",
        "signature_b64",
    }
    if not required_top.issubset(package.keys()):
        raise ValueError("Malformed package: missing required manifest fields.")

    # 1. Verify Ed25519 signature BEFORE any cryptographic decryption
    signature = _b64d(package["signature_b64"])
    canonical_bytes = _canonical_manifest_bytes(package)
    try:
        sender_ed_pub.verify(signature, canonical_bytes)
    except InvalidSignature as exc:
        raise ValueError("Ed25519 signature verification failed: manifest tampered or wrong sender key.") from exc

    # 2. Replay & freshness checks
    package_id = str(package["package_id"])
    if seen_package_ids is not None:
        if package_id in seen_package_ids:
            raise ValueError(f"Replay detected: package_id '{package_id}' has already been processed.")

    if max_age_sec is not None:
        current_time = int(time.time()) if now_ts is None else int(now_ts)
        age = current_time - int(package["timestamp"])
        if age > max_age_sec:
            raise ValueError(f"Package expired: age {age}s exceeds max_age_sec ({max_age_sec}s).")
        if age < -60:
            raise ValueError("Package timestamp is invalid (too far in the future).")

    # 3. Recompute shared secret & derive KEK
    try:
        eph_pub_bytes = _b64d(package["kex"]["ephemeral_pub_b64"])
        hkdf_salt = _b64d(package["kex"]["hkdf_salt_b64"])
        eph_pub = x25519.X25519PublicKey.from_public_bytes(eph_pub_bytes)
    except Exception as exc:
        raise ValueError("Invalid ephemeral X25519 public key or salt.") from exc

    shared_secret = recipient_x_priv.exchange(eph_pub)
    sender_id = str(package["sender_id"])
    recipient_id = str(package["recipient_id"])
    kek = _derive_kek(shared_secret, hkdf_salt, sender_id, recipient_id)

    # 4. Unwrap DEK with AES-256-GCM
    wrap_nonce = _b64d(package["key_wrap"]["nonce_b64"])
    wrapped_dek = _b64d(package["key_wrap"]["wrapped_dek_b64"])
    wrap_aad = f"dek-wrap|{package_id}|{sender_id}->{recipient_id}".encode("utf-8")
    try:
        dek = AESGCM(kek).decrypt(wrap_nonce, wrapped_dek, wrap_aad)
    except InvalidTag as exc:
        raise ValueError("DEK unwrap failed: wrong recipient private key or corrupted key wrap.") from exc

    # 5. Decrypt file payload with AES-256-GCM
    payload_nonce = _b64d(package["payload"]["nonce_b64"])
    ciphertext = _b64d(package["payload"]["ciphertext_b64"])
    filename = str(package["filename"])
    ts = int(package["timestamp"])
    payload_aad = f"{package_id}|{filename}|{ts}".encode("utf-8")
    try:
        plaintext = AESGCM(dek).decrypt(payload_nonce, ciphertext, payload_aad)
    except InvalidTag as exc:
        raise ValueError("Payload decryption failed: ciphertext or authentication tag tampered.") from exc

    # 6. Double-check SHA-256 plaintext digest
    actual_sha256 = hashlib.sha256(plaintext).hexdigest()
    if actual_sha256 != package["plaintext_sha256"]:
        raise ValueError("SHA-256 plaintext digest mismatch after decryption.")

    # Mark package_id as consumed only after full verification succeeds
    if seen_package_ids is not None:
        seen_package_ids.add(package_id)

    metadata = {
        "package_id": package_id,
        "sender_id": sender_id,
        "recipient_id": recipient_id,
        "filename": filename,
        "timestamp": ts,
        "sha256": actual_sha256,
    }
    return plaintext, metadata