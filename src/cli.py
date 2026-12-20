import argparse
import csv
import json
import tempfile
import time
from pathlib import Path
from src.crypto_engine import decrypt_file_package, encrypt_file_package
from src.key_manager import (
    generate_user_keys,
    load_ed25519_private_key,
    load_ed25519_public_key,
    load_x25519_private_key,
    load_x25519_public_key,
)


def main():
    parser = argparse.ArgumentParser(description="Hybrid Cryptographic File Sharing CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("keygen", help="Generate X25519 & Ed25519 keypairs")
    p_gen.add_argument("--out", default="./keys_demo")
    p_gen.add_argument("--user", required=True)

    p_enc = sub.add_parser("encrypt", help="Encrypt and sign a file package")
    p_enc.add_argument("--in", dest="inp", required=True)
    p_enc.add_argument("--out", required=True)
    p_enc.add_argument("--sender-id", default="alice")
    p_enc.add_argument("--recipient-id", default="bob")
    p_enc.add_argument("--sender-ed-priv", required=True)
    p_enc.add_argument("--recipient-x-pub", required=True)

    p_dec = sub.add_parser("decrypt", help="Verify and decrypt a file package")
    p_dec.add_argument("--in", dest="inp", required=True)
    p_dec.add_argument("--out", required=True)
    p_dec.add_argument("--recipient-x-priv", required=True)
    p_dec.add_argument("--sender-ed-pub", required=True)
    p_dec.add_argument("--max-age", type=int, default=None)

    p_bench = sub.add_parser("benchmark", help="Run controlled encryption/decryption benchmarks")
    p_bench.add_argument("--sizes-kb", nargs="+", type=int, default=[1, 64, 512, 2048])
    p_bench.add_argument("--repeats", type=int, default=5)
    p_bench.add_argument("--out-csv", default="results/benchmark.csv")

    args = parser.parse_args()

    if args.cmd == "keygen":
        paths = generate_user_keys(args.out, args.user)
        print(json.dumps({k: str(v) for k, v in paths.items()}, indent=2))
    elif args.cmd == "encrypt":
        manifest = encrypt_file_package(
            input_file=args.inp,
            output_package=args.out,
            sender_ed_priv=load_ed25519_private_key(args.sender_ed_priv),
            recipient_x_pub=load_x25519_public_key(args.recipient_x_pub),
            sender_id=args.sender_id,
            recipient_id=args.recipient_id,
        )
        print(f"Encrypted package saved to {args.out} (id={manifest['package_id']})")
    elif args.cmd == "decrypt":
        info = decrypt_file_package(
            package_file=args.inp,
            output_file=args.out,
            recipient_x_priv=load_x25519_private_key(args.recipient_x_priv),
            sender_ed_pub=load_ed25519_public_key(args.sender_ed_pub),
            max_age_sec=args.max_age,
        )
        print(json.dumps(info, indent=2))
    elif args.cmd == "benchmark":
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            alice = generate_user_keys(tmp_path / "keys", "alice")
            bob = generate_user_keys(tmp_path / "keys", "bob")
            s_priv = load_ed25519_private_key(alice["ed25519_priv"])
            s_pub = load_ed25519_public_key(alice["ed25519_pub"])
            r_priv = load_x25519_private_key(bob["x25519_priv"])
            r_pub = load_x25519_public_key(bob["x25519_pub"])

            out_csv = Path(args.out_csv)
            out_csv.parent.mkdir(parents=True, exist_ok=True)
            rows = []

            for size_kb in args.sizes_kb:
                sample = tmp_path / f"sample_{size_kb}kb.bin"
                sample.write_bytes(os_urandom := __import__("os").urandom(size_kb * 1024))
                pkg = tmp_path / f"pkg_{size_kb}kb.json"
                dec = tmp_path / f"dec_{size_kb}kb.bin"

                for rep in range(1, args.repeats + 1):
                    t0 = time.perf_counter()
                    encrypt_file_package(sample, pkg, s_priv, r_pub)
                    enc_ms = (time.perf_counter() - t0) * 1000

                    t1 = time.perf_counter()
                    decrypt_file_package(pkg, dec, r_priv, s_pub)
                    dec_ms = (time.perf_counter() - t1) * 1000

                    rows.append({
                        "size_kb": size_kb,
                        "repeat": rep,
                        "encrypt_ms": round(enc_ms, 3),
                        "decrypt_ms": round(dec_ms, 3),
                    })

            with out_csv.open("w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=["size_kb", "repeat", "encrypt_ms", "decrypt_ms"])
                writer.writeheader()
                writer.writerows(rows)
            print(f"Benchmark saved to {out_csv}")


if __name__ == "__main__":
    main()