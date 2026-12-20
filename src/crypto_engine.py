import base64
import hashlib
import json
import os
import time
from pathlib import Path
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _derive_wrap_key(shared_secret: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    ).derive(shared_secret)


def _canonical_manifest_bytes(manifest: dict) -> bytes:
    payload = {k: v for k, v in manifest.items() if k != "signature_b64"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_file_package(
    input_file: str | Path,
    output_package: str | Path,
    sender_ed_priv: ed25519.Ed25519PrivateKey,
    recipient_x_pub: x25519.X25519PublicKey,
    sender_id: str = "sender",
    recipient_id: str = "recipient",
) -> dict:
    src = Path(input_file)
    plaintext = src.read_bytes()
    plaintext_sha256 = hashlib.sha256(plaintext).hexdigest()

    # 1. Ephemeral X25519 key exchange + HKDF untuk membungkus DEK
    eph_priv = x25519.X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    shared_secret = eph_priv.exchange(recipient_x_pub)
    salt = os.urandom(16)
    info = f"file-share|{sender_id}->{recipient_id}".encode("utf-8")
    kek = _derive_wrap_key(shared_secret, salt, info)

    # 2. Enkripsi DEK dengan AES-256-GCM
    dek = AESGCM.generate_key(bit_length=256)
    kek_nonce = os.urandom(12)
    wrapped_dek = AESGCM(kek).encrypt(kek_nonce, dek, info)

    # 3. Enkripsi isi file dengan AES-256-GCM
    file_nonce = os.urandom(12)
    timestamp = int(time.time())
    package_id = base64.urlsafe_b64encode(os.urandom(12)).decode("ascii")
    aad = f"{package_id}|{src.name}|{timestamp}".encode("utf-8")
    ciphertext = AESGCM(dek).encrypt(file_nonce, plaintext, aad)

    manifest = {
        "version": 1,
        "package_id": package_id,
        "filename": src.name,
        "sender_id": sender_id,
        "recipient_id": recipient_id,
        "timestamp": timestamp,
        "plaintext_sha256": plaintext_sha256,
        "kdf": "HKDF-SHA256",
        "aead": "AES-256-GCM",
        "kem": "X25519",
        "sig": "Ed25519",
        "eph_pub_b64": base64.b64encode(eph_pub_raw).decode("ascii"),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "kek_nonce_b64": base64.b64encode(kek_nonce).decode("ascii"),
        "wrapped_dek_b64": base64.b64encode(wrapped_dek).decode("ascii"),
        "file_nonce_b64": base64.b64encode(file_nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }

    # 4. Tanda tangan digital atas manifest (autentikasi pengirim & anti-tamper)
    signature = sender_ed_priv.sign(_canonical_manifest_bytes(manifest))
    manifest["signature_b64"] = base64.b64encode(signature).decode("ascii")

    out = Path(output_package)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def decrypt_file_package(
    package_file: str | Path,
    output_file: str | Path,
    recipient_x_priv: x25519.X25519PrivateKey,
    sender_ed_pub: ed25519.Ed25519PublicKey,
    seen_package_ids: set[str] | None = None,
    max_age_sec: int | None = None,
) -> dict:
    manifest = json.loads(Path(package_file).read_text(encoding="utf-8"))

    # 1. Verifikasi tanda tangan Ed25519
    signature = base64.b64decode(manifest["signature_b64"])
    try:
        sender_ed_pub.verify(signature, _canonical_manifest_bytes(manifest))
    except InvalidSignature as exc:
        raise ValueError("Signature verification failed: manifest tampered or wrong sender key.") from exc

    # 2. Cek replay sederhana
    pkg_id = manifest["package_id"]
    if seen_package_ids is not None:
        if pkg_id in seen_package_ids:
            raise ValueError(f"Replay detected: package_id {pkg_id} already processed.")
        seen_package_ids.add(pkg_id)

    if max_age_sec is not None:
        age = int(time.time()) - int(manifest["timestamp"])
        if age > max_age_sec:
            raise ValueError(f"Package expired (age={age}s > max_age_sec={max_age_sec}s).")

    # 3. Turunkan KEK & buka DEK
    eph_pub = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(manifest["eph_pub_b64"]))
    shared_secret = recipient_x_priv.exchange(eph_pub)
    salt = base64.b64decode(manifest["salt_b64"])
    info = f"file-share|{manifest['sender_id']}->{manifest['recipient_id']}".encode("utf-8")
    kek = _derive_wrap_key(shared_secret, salt, info)

    kek_nonce = base64.b64decode(manifest["kek_nonce_b64"])
    wrapped_dek = base64.b64decode(manifest["wrapped_dek_b64"])
    try:
        dek = AESGCM(kek).decrypt(kek_nonce, wrapped_dek, info)
    except InvalidTag as exc:
        raise ValueError("DEK unwrap failed: wrong recipient key or tampered header.") from exc

    # 4. Dekripsi file & cek integritas SHA-256
    file_nonce = base64.b64decode(manifest["file_nonce_b64"])
    ciphertext = base64.b64decode(manifest["ciphertext_b64"])
    aad = f"{pkg_id}|{manifest['filename']}|{manifest['timestamp']}".encode("utf-8")
    try:
        plaintext = AESGCM(dek).decrypt(file_nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError("Ciphertext authentication failed: file modified or tag invalid.") from exc

    actual_sha256 = hashlib.sha256(plaintext).hexdigest()
    if actual_sha256 != manifest["plaintext_sha256"]:
        raise ValueError("Plaintext SHA-256 mismatch.")

    out = Path(output_file)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(plaintext)
    return {
        "package_id": pkg_id,
        "filename": manifest["filename"],
        "sender_id": manifest["sender_id"],
        "recipient_id": manifest["recipient_id"],
        "sha256_verified": True,
    }