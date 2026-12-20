"""Key generation, serialization, and loading utilities for X25519 and Ed25519."""

from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519


def generate_user_keys(base_dir: str | Path, user_id: str) -> dict[str, Path]:
    """Generate X25519 (key agreement) and Ed25519 (signing) keypairs for a user."""
    if not user_id or not user_id.strip():
        raise ValueError("user_id must not be empty.")

    user_dir = Path(base_dir) / user_id.strip()
    user_dir.mkdir(parents=True, exist_ok=True)

    # 1. X25519 Keypair (ECDH)
    x_priv = x25519.X25519PrivateKey.generate()
    x_pub = x_priv.public_key()

    # 2. Ed25519 Keypair (Digital Signature)
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()

    paths = {
        "x25519_private": user_dir / "x25519_private.pem",
        "x25519_public": user_dir / "x25519_public.pem",
        "ed25519_private": user_dir / "ed25519_private.pem",
        "ed25519_public": user_dir / "ed25519_public.pem",
    }

    paths["x25519_private"].write_bytes(
        x_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    paths["x25519_public"].write_bytes(
        x_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    paths["ed25519_private"].write_bytes(
        ed_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    paths["ed25519_public"].write_bytes(
        ed_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    return paths


def load_x25519_private_key(path: str | Path) -> x25519.X25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, x25519.X25519PrivateKey):
        raise ValueError(f"Expected X25519 private key at {path}")
    return key


def load_x25519_public_key(path: str | Path) -> x25519.X25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, x25519.X25519PublicKey):
        raise ValueError(f"Expected X25519 public key at {path}")
    return key


def load_ed25519_private_key(path: str | Path) -> ed25519.Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise ValueError(f"Expected Ed25519 private key at {path}")
    return key


def load_ed25519_public_key(path: str | Path) -> ed25519.Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise ValueError(f"Expected Ed25519 public key at {path}")
    return key