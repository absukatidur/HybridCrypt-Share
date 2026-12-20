from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519


def generate_user_keys(out_dir: str, user_id: str) -> dict[str, Path]:
    base = Path(out_dir) / user_id
    base.mkdir(parents=True, exist_ok=True)

    x_priv = x25519.X25519PrivateKey.generate()
    x_pub = x_priv.public_key()

    ed_priv = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed_priv.public_key()

    paths = {
        "x25519_priv": base / "x25519_private.pem",
        "x25519_pub": base / "x25519_public.pem",
        "ed25519_priv": base / "ed25519_private.pem",
        "ed25519_pub": base / "ed25519_public.pem",
    }

    paths["x25519_priv"].write_bytes(
        x_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    paths["x25519_pub"].write_bytes(
        x_pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    paths["ed25519_priv"].write_bytes(
        ed_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    paths["ed25519_pub"].write_bytes(
        ed_pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return paths


def load_x25519_private_key(path: str | Path):
    data = Path(path).read_bytes()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, x25519.X25519PrivateKey):
        raise ValueError("Key is not an X25519 private key.")
    return key


def load_x25519_public_key(path: str | Path):
    data = Path(path).read_bytes()
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, x25519.X25519PublicKey):
        raise ValueError("Key is not an X25519 public key.")
    return key


def load_ed25519_private_key(path: str | Path):
    data = Path(path).read_bytes()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise ValueError("Key is not an Ed25519 private key.")
    return key


def load_ed25519_public_key(path: str | Path):
    data = Path(path).read_bytes()
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise ValueError("Key is not an Ed25519 public key.")
    return key