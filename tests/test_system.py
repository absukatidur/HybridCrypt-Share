"""Automated functional, negative security, and CLI tests for HybridCrypt Share."""

import base64
import copy
import time
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from src.crypto_engine import decrypt_package, encrypt_package
from src.key_manager import (
    generate_user_keys,
    load_ed25519_private_key,
    load_ed25519_public_key,
    load_x25519_private_key,
    load_x25519_public_key,
)


@pytest.fixture
def actors(tmp_path):
    alice_paths = generate_user_keys(tmp_path, "alice")
    bob_paths = generate_user_keys(tmp_path, "bob")
    eve_paths = generate_user_keys(tmp_path, "eve")

    return {
        "alice_ed_priv": load_ed25519_private_key(alice_paths["ed25519_private"]),
        "alice_ed_pub": load_ed25519_public_key(alice_paths["ed25519_public"]),
        "bob_x_priv": load_x25519_private_key(bob_paths["x25519_private"]),
        "bob_x_pub": load_x25519_public_key(bob_paths["x25519_public"]),
        "eve_x_priv": load_x25519_private_key(eve_paths["x25519_private"]),
        "eve_ed_pub": load_ed25519_public_key(eve_paths["ed25519_public"]),
    }


def test_normal_encrypt_decrypt_roundtrip(actors):
    """Positive test: valid keys, fresh package_id, and intact ciphertext succeed."""
    sample_data = b"Confidential Informatics Engineering final project test payload."
    pkg = encrypt_package(
        plaintext=sample_data,
        filename="secret.txt",
        sender_id="alice",
        recipient_id="bob",
        sender_ed_priv=actors["alice_ed_priv"],
        recipient_x_pub=actors["bob_x_pub"],
    )

    seen_ids = set()
    recovered, meta = decrypt_package(
        package=pkg,
        recipient_x_priv=actors["bob_x_priv"],
        sender_ed_pub=actors["alice_ed_pub"],
        seen_package_ids=seen_ids,
        max_age_sec=3600,
    )

    assert recovered == sample_data
    assert meta["sender_id"] == "alice"
    assert meta["recipient_id"] == "bob"
    assert pkg["package_id"] in seen_ids


def test_wrong_recipient_private_key_rejected(actors):
    """Negative test: unauthorized recipient (Eve) cannot unwrap DEK."""
    pkg = encrypt_package(
        plaintext=b"Top secret data for Bob only",
        filename="bob_only.txt",
        sender_id="alice",
        recipient_id="bob",
        sender_ed_priv=actors["alice_ed_priv"],
        recipient_x_pub=actors["bob_x_pub"],
    )

    with pytest.raises(ValueError, match="DEK unwrap failed"):
        decrypt_package(
            package=pkg,
            recipient_x_priv=actors["eve_x_priv"],
            sender_ed_pub=actors["alice_ed_pub"],
        )


def test_wrong_sender_public_key_rejected(actors):
    """Negative test: verifying with wrong sender public key fails Ed25519 check."""
    pkg = encrypt_package(
        plaintext=b"Authenticated message from Alice",
        filename="msg.txt",
        sender_id="alice",
        recipient_id="bob",
        sender_ed_priv=actors["alice_ed_priv"],
        recipient_x_pub=actors["bob_x_pub"],
    )

    with pytest.raises(ValueError, match="Ed25519 signature verification failed"):
        decrypt_package(
            package=pkg,
            recipient_x_priv=actors["bob_x_priv"],
            sender_ed_pub=actors["eve_ed_pub"],
        )


def test_ciphertext_tampering_rejected(actors):
    """Negative test: flipping 1 bit in ciphertext fails AES-256-GCM tag check."""
    pkg = encrypt_package(
        plaintext=b"Integrity protected file payload",
        filename="data.bin",
        sender_id="alice",
        recipient_id="bob",
        sender_ed_priv=actors["alice_ed_priv"],
        recipient_x_pub=actors["bob_x_pub"],
    )

    tampered = copy.deepcopy(pkg)
    raw_ct = bytearray(base64.b64decode(tampered["payload"]["ciphertext_b64"]))
    raw_ct[0] ^= 0x01  # Flip 1 bit
    tampered["payload"]["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")

    # Re-sign tampered payload to isolate AES-GCM authentication tag failure
    from src.crypto_engine import _canonical_manifest_bytes
    tampered["signature_b64"] = base64.b64encode(
        actors["alice_ed_priv"].sign(_canonical_manifest_bytes(tampered))
    ).decode("ascii")

    with pytest.raises(ValueError, match="Payload decryption failed"):
        decrypt_package(
            package=tampered,
            recipient_x_priv=actors["bob_x_priv"],
            sender_ed_pub=actors["alice_ed_pub"],
        )


def test_manifest_metadata_tampering_rejected(actors):
    """Negative test: modifying sender_id or recipient_id invalidates Ed25519 signature."""
    pkg = encrypt_package(
        plaintext=b"Metadata bound payload",
        filename="report.pdf",
        sender_id="alice",
        recipient_id="bob",
        sender_ed_priv=actors["alice_ed_priv"],
        recipient_x_pub=actors["bob_x_pub"],
    )

    tampered = copy.deepcopy(pkg)
    tampered["recipient_id"] = "eve"

    with pytest.raises(ValueError, match="Ed25519 signature verification failed"):
        decrypt_package(
            package=tampered,
            recipient_x_priv=actors["bob_x_priv"],
            sender_ed_pub=actors["alice_ed_pub"],
        )


def test_replay_attack_rejected(actors):
    """Negative test: submitting the same package_id twice triggers replay protection."""
    pkg = encrypt_package(
        plaintext=b"Single-use transfer",
        filename="once.txt",
        sender_id="alice",
        recipient_id="bob",
        sender_ed_priv=actors["alice_ed_priv"],
        recipient_x_pub=actors["bob_x_pub"],
    )

    seen_ids = set()
    decrypt_package(
        package=pkg,
        recipient_x_priv=actors["bob_x_priv"],
        sender_ed_pub=actors["alice_ed_pub"],
        seen_package_ids=seen_ids,
    )

    with pytest.raises(ValueError, match="Replay detected"):
        decrypt_package(
            package=pkg,
            recipient_x_priv=actors["bob_x_priv"],
            sender_ed_pub=actors["alice_ed_pub"],
            seen_package_ids=seen_ids,
        )


def test_expired_package_rejected(actors):
    """Negative test: package older than max_age_sec is rejected."""
    old_ts = int(time.time()) - 7200  # 2 hours ago
    pkg = encrypt_package(
        plaintext=b"Time-sensitive document",
        filename="urgent.txt",
        sender_id="alice",
        recipient_id="bob",
        sender_ed_priv=actors["alice_ed_priv"],
        recipient_x_pub=actors["bob_x_pub"],
        timestamp=old_ts,
    )

    with pytest.raises(ValueError, match="Package expired"):
        decrypt_package(
            package=pkg,
            recipient_x_priv=actors["bob_x_priv"],
            sender_ed_pub=actors["alice_ed_pub"],
            max_age_sec=3600,
        )