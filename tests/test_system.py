import base64
import json
import pytest
from src.crypto_engine import decrypt_file_package, encrypt_file_package
from src.key_manager import (
    generate_user_keys,
    load_ed25519_private_key,
    load_ed25519_public_key,
    load_x25519_private_key,
    load_x25519_public_key,
)


def test_normal_encrypt_decrypt(tmp_path):
    alice = generate_user_keys(tmp_path / "keys", "alice")
    bob = generate_user_keys(tmp_path / "keys", "bob")

    src = tmp_path / "note.txt"
    src.write_text("Dokumen rahasia HMIF / mata kuliah Kriptografi.", encoding="utf-8")
    pkg = tmp_path / "note.pkg.json"
    out = tmp_path / "note_dec.txt"

    encrypt_file_package(
        src,
        pkg,
        load_ed25519_private_key(alice["ed25519_priv"]),
        load_x25519_public_key(bob["x25519_pub"]),
        sender_id="alice",
        recipient_id="bob",
    )

    seen = set()
    res = decrypt_file_package(
        pkg,
        out,
        load_x25519_private_key(bob["x25519_priv"]),
        load_ed25519_public_key(alice["ed25519_pub"]),
        seen_package_ids=seen,
        max_age_sec=300,
    )
    assert res["sha256_verified"] is True
    assert out.read_bytes() == src.read_bytes()


def test_wrong_recipient_key_rejected(tmp_path):
    alice = generate_user_keys(tmp_path / "keys", "alice")
    bob = generate_user_keys(tmp_path / "keys", "bob")
    mallory = generate_user_keys(tmp_path / "keys", "mallory")

    src = tmp_path / "secret.bin"
    src.write_bytes(b"payload-rahasia-12345")
    pkg = tmp_path / "secret.pkg.json"

    encrypt_file_package(
        src,
        pkg,
        load_ed25519_private_key(alice["ed25519_priv"]),
        load_x25519_public_key(bob["x25519_pub"]),
    )

    with pytest.raises(ValueError):
        decrypt_file_package(
            pkg,
            tmp_path / "fail.bin",
            load_x25519_private_key(mallory["x25519_priv"]),
            load_ed25519_public_key(alice["ed25519_pub"]),
        )


def test_ciphertext_tampering_rejected(tmp_path):
    alice = generate_user_keys(tmp_path / "keys", "alice")
    bob = generate_user_keys(tmp_path / "keys", "bob")

    src = tmp_path / "data.txt"
    src.write_text("integritas penting", encoding="utf-8")
    pkg = tmp_path / "data.pkg.json"

    encrypt_file_package(
        src,
        pkg,
        load_ed25519_private_key(alice["ed25519_priv"]),
        load_x25519_public_key(bob["x25519_pub"]),
    )

    data = json.loads(pkg.read_text(encoding="utf-8"))
    raw = bytearray(base64.b64decode(data["ciphertext_b64"]))
    raw[-1] ^= 0xFF
    data["ciphertext_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
    pkg.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError):
        decrypt_file_package(
            pkg,
            tmp_path / "tampered.txt",
            load_x25519_private_key(bob["x25519_priv"]),
            load_ed25519_public_key(alice["ed25519_pub"]),
        )


def test_replay_rejected(tmp_path):
    alice = generate_user_keys(tmp_path / "keys", "alice")
    bob = generate_user_keys(tmp_path / "keys", "bob")

    src = tmp_path / "msg.txt"
    src.write_text("pesan sekali pakai", encoding="utf-8")
    pkg = tmp_path / "msg.pkg.json"

    encrypt_file_package(
        src,
        pkg,
        load_ed25519_private_key(alice["ed25519_priv"]),
        load_x25519_public_key(bob["x25519_pub"]),
    )

    seen = set()
    decrypt_file_package(
        pkg,
        tmp_path / "out1.txt",
        load_x25519_private_key(bob["x25519_priv"]),
        load_ed25519_public_key(alice["ed25519_pub"]),
        seen_package_ids=seen,
    )

    with pytest.raises(ValueError, match="Replay detected"):
        decrypt_file_package(
            pkg,
            tmp_path / "out2.txt",
            load_x25519_private_key(bob["x25519_priv"]),
            load_ed25519_public_key(alice["ed25519_pub"]),
            seen_package_ids=seen,
        )