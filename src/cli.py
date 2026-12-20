"""Command-Line Interface for HybridCrypt Share."""

import argparse
import csv
import json
import os
import statistics
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from src.crypto_engine import decrypt_package, encrypt_package
from src.key_manager import (
    generate_user_keys,
    load_ed25519_private_key,
    load_ed25519_public_key,
    load_x25519_private_key,
    load_x25519_public_key,
)


def cmd_keygen(args: argparse.Namespace) -> None:
    paths = generate_user_keys(args.out, args.user)
    print(f"[OK] Generated X25519 and Ed25519 keypairs for user '{args.user}':")
    for label, p in paths.items():
        print(f"  - {label}: {p}")


def cmd_encrypt(args: argparse.Namespace) -> None:
    in_path = Path(args.input)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    plaintext = in_path.read_bytes()
    sender_ed_priv = load_ed25519_private_key(args.sender_ed_priv)
    recipient_x_pub = load_x25519_public_key(args.recipient_x_pub)

    pkg = encrypt_package(
        plaintext=plaintext,
        filename=in_path.name,
        sender_id=args.sender_id,
        recipient_id=args.recipient_id,
        sender_ed_priv=sender_ed_priv,
        recipient_x_pub=recipient_x_pub,
    )
    out_path.write_text(json.dumps(pkg, indent=2), encoding="utf-8")
    print(f"[OK] Encrypted & signed '{in_path}' -> '{out_path}' (package_id={pkg['package_id']})")


def cmd_decrypt(args: argparse.Namespace) -> None:
    in_path = Path(args.input)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    pkg = json.loads(in_path.read_text(encoding="utf-8"))
    recipient_x_priv = load_x25519_private_key(args.recipient_x_priv)
    sender_ed_pub = load_ed25519_public_key(args.sender_ed_pub)

    max_age = None if args.max_age <= 0 else args.max_age
    plaintext, meta = decrypt_package(
        package=pkg,
        recipient_x_priv=recipient_x_priv,
        sender_ed_pub=sender_ed_pub,
        seen_package_ids=set(),
        max_age_sec=max_age,
    )
    out_path.write_bytes(plaintext)
    print(
        f"[OK] Verified & decrypted '{in_path}' -> '{out_path}' "
        f"(sender={meta['sender_id']}, sha256={meta['sha256'][:16]}...)"
    )


def cmd_benchmark(args: argparse.Namespace) -> None:
    out_csv = Path(args.out_csv)
    out_csv.parent.mkdir(parents=True, exist_ok=True)

    alice_ed_priv = ed25519.Ed25519PrivateKey.generate()
    alice_ed_pub = alice_ed_priv.public_key()
    bob_x_priv = x25519.X25519PrivateKey.generate()
    bob_x_pub = bob_x_priv.public_key()

    rows = []
    print(f"{'Size (KB)':>10} | {'Enc Mean (ms)':>14} | {'Dec Mean (ms)':>14} | {'Enc MB/s':>10} | {'Dec MB/s':>10}")
    print("-" * 70)

    for size_kb in args.sizes_kb:
        data_bytes = os.urandom(size_kb * 1024)
        size_mb = (size_kb * 1024) / (1024 * 1024)
        enc_times_ms = []
        dec_times_ms = []
        pkg_size_bytes = 0

        for _ in range(args.repeats):
            t0 = time.perf_counter()
            pkg = encrypt_package(
                plaintext=data_bytes,
                filename=f"bench_{size_kb}kb.bin",
                sender_id="alice",
                recipient_id="bob",
                sender_ed_priv=alice_ed_priv,
                recipient_x_pub=bob_x_pub,
            )
            t1 = time.perf_counter()
            enc_ms = (t1 - t0) * 1000.0
            enc_times_ms.append(enc_ms)
            pkg_size_bytes = len(json.dumps(pkg).encode("utf-8"))

            t2 = time.perf_counter()
            recovered, _ = decrypt_package(
                package=pkg,
                recipient_x_priv=bob_x_priv,
                sender_ed_pub=alice_ed_pub,
                seen_package_ids=set(),
                max_age_sec=3600,
            )
            t3 = time.perf_counter()
            assert recovered == data_bytes
            dec_ms = (t3 - t2) * 1000.0
            dec_times_ms.append(dec_ms)

        enc_mean = statistics.mean(enc_times_ms)
        enc_std = statistics.stdev(enc_times_ms) if len(enc_times_ms) > 1 else 0.0
        dec_mean = statistics.mean(dec_times_ms)
        dec_std = statistics.stdev(dec_times_ms) if len(dec_times_ms) > 1 else 0.0

        enc_mbps = size_mb / (enc_mean / 1000.0) if enc_mean > 0 else 0.0
        dec_mbps = size_mb / (dec_mean / 1000.0) if dec_mean > 0 else 0.0

        print(f"{size_kb:10d} | {enc_mean:14.4f} | {dec_mean:14.4f} | {enc_mbps:10.2f} | {dec_mbps:10.2f}")
        rows.append(
            {
                "size_kb": size_kb,
                "repeats": args.repeats,
                "package_bytes": pkg_size_bytes,
                "enc_mean_ms": round(enc_mean, 4),
                "enc_std_ms": round(enc_std, 4),
                "dec_mean_ms": round(dec_mean, 4),
                "dec_std_ms": round(dec_std, 4),
                "enc_throughput_mbps": round(enc_mbps, 4),
                "dec_throughput_mbps": round(dec_mbps, 4),
            }
        )

    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print(f"\n[OK] Benchmark results saved to '{out_csv}'")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hybridcrypt-share", description="HybridCrypt Share CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_key = sub.add_parser("keygen", help="Generate X25519 and Ed25519 keypairs for a user")
    p_key.add_argument("--out", required=True, help="Output keystore directory")
    p_key.add_argument("--user", required=True, help="User identifier")
    p_key.set_defaults(func=cmd_keygen)

    # encrypt
    p_enc = sub.add_parser("encrypt", help="Encrypt and sign a file into .pkg.json")
    p_enc.add_argument("--in", dest="input", required=True, help="Input plaintext file")
    p_enc.add_argument("--out", dest="output", required=True, help="Output .pkg.json path")
    p_enc.add_argument("--sender-id", required=True, help="Sender ID")
    p_enc.add_argument("--recipient-id", required=True, help="Recipient ID")
    p_enc.add_argument("--sender-ed-priv", required=True, help="Sender Ed25519 private key PEM")
    p_enc.add_argument("--recipient-x-pub", required=True, help="Recipient X25519 public key PEM")
    p_enc.set_defaults(func=cmd_encrypt)

    # decrypt
    p_dec = sub.add_parser("decrypt", help="Verify and decrypt a .pkg.json package")
    p_dec.add_argument("--in", dest="input", required=True, help="Input .pkg.json path")
    p_dec.add_argument("--out", dest="output", required=True, help="Output decrypted file path")
    p_dec.add_argument("--recipient-x-priv", required=True, help="Recipient X25519 private key PEM")
    p_dec.add_argument("--sender-ed-pub", required=True, help="Sender Ed25519 public key PEM")
    p_dec.add_argument("--max-age", type=int, default=3600, help="Max package age in seconds (0 to disable)")
    p_dec.set_defaults(func=cmd_decrypt)

    # benchmark
    p_bench = sub.add_parser("benchmark", help="Run encryption/decryption performance benchmarks")
    p_bench.add_argument("--sizes-kb", nargs="+", type=int, default=[1, 64, 512, 2048], help="Payload sizes in KB")
    p_bench.add_argument("--repeats", type=int, default=5, help="Repetitions per size")
    p_bench.add_argument("--out-csv", default="results/benchmark.csv", help="Output CSV path")
    p_bench.set_defaults(func=cmd_benchmark)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()