"""
Measures how the REAL server's end-to-end request latency changes as a
single software version's review history grows -- the dimension the
original (now-removed) "Ledger performance" section covered by
benchmarking pymerkle.SqliteTree directly. This script answers the same
question (does performance hold up as N grows?) but through the real
Flask application over real HTTP, the same way server_load_test.py and
rate_sweep_test.py do, rather than against the library in isolation.

One software version's review tree is grown to checkpoints
N = 10, 100, 1,000, 10,000, 50,000 (background entries are appended
directly via pymerkle -- the same synthetic-entry approach the original
merkle_bench.py used -- so reaching each checkpoint takes seconds, not the
cost of 50,000 real signed HTTP submissions; nothing about what's
*measured* goes through that shortcut). At each checkpoint, 15 REAL,
fully signed, CAPTCHA-solved HTTP review submissions and 15 real HTTP
reads of that version's full review list are timed.

Two real operations are compared on purpose, because they are NOT
expected to behave the same way:
  - add_review (merkle.py) opens the tree, appends ONE entry, closes it:
    an O(1)-amortized operation regardless of how large the tree already
    is, so write latency should stay flat as N grows.
  - get_version_reviews (merkle.py) reads EVERY entry in the tree, 1..N,
    in a loop, to answer one request: an O(N) operation, so read latency
    (and response size) should grow roughly linearly with N. This is a
    real, previously undocumented scalability limit of the current
    implementation, not a hypothetical one -- this script's job is to
    confirm (or refute) that it actually shows up in practice, and by how
    much.

Output: results/tree_growth.csv, plotted by plot_tree_growth.py as
checkpoint size N (x, log) vs. latency (y) for both operations.

Run: python3 tree_growth_test.py
"""
import csv
import datetime
import hashlib
import json
import os
import statistics
import sys
import tempfile
import threading
import time

_RUN_DIR = tempfile.mkdtemp(prefix="updatemate_tree_growth_")
os.chdir(_RUN_DIR)

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "up2date", "updatemate_server", "src"))

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pymerkle import SqliteTree

from updatemate_server.app import create_app
from updatemate_server.auth import canonical_review_payload
from updatemate_server import captcha

HOST, PORT = "127.0.0.1", 5802
BASE_URL = f"http://{HOST}:{PORT}"
RESULTS_DIR = os.path.join(_HERE, "results")
os.makedirs(RESULTS_DIR, exist_ok=True)

CHECKPOINTS = [10, 100, 1_000, 10_000, 50_000]
SAMPLES_PER_CHECKPOINT = 15


def post(path, payload_dict):
    return requests.post(f"{BASE_URL}{path}", json=json.dumps(payload_dict), timeout=30)


def build_self_signed_code_signing_cert(private_key, common_name, org_name):
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org_name),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
        .sign(private_key, hashes.SHA256())
    )


def authenticode_sign(private_key, cert, binary_bytes: bytes) -> str:
    der = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(binary_bytes)
        .add_signer(cert, private_key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
    )
    return der.hex()


def register_version() -> str:
    dev_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = build_self_signed_code_signing_cert(
        dev_key, common_name="Demo Publisher", org_name="UpdateMate Tree Growth Test"
    )
    binary_bytes = b"MZ...tree growth placeholder binary..."
    raw_data_hex = authenticode_sign(dev_key, cert, binary_bytes)
    file_hash = hashlib.sha256(binary_bytes).hexdigest()
    product_name = "TreeGrowthApp"
    payload = {
        "file_properties": {
            "FixedFileInfo": {},
            "StringFileInfo": {"ProductName": product_name, "ProductVersion": "1.0.0"},
        },
        "signatures": [{
            "general": "PKCS7", "hash": file_hash, "raw_data": raw_data_hex,
            "certificates": [{
                "issuer": cert.issuer.rfc4514_string(),
                "subject": cert.subject.rfc4514_string(),
                "signature_algorithm": cert.signature_algorithm_oid._name,
                "valid_from": list(cert.not_valid_before_utc.timetuple())[:6],
                "valid_to": list(cert.not_valid_after_utc.timetuple())[:6],
            }],
        }],
    }
    r = post("/software/version", payload)
    r.raise_for_status()
    return f"{product_name}-{file_hash}"


def fill_background_entries(reviews_db_path: str, how_many: int):
    """Appends `how_many` synthetic-but-schema-valid review entries
    directly via pymerkle, bypassing signing/CAPTCHA/HTTP entirely -- the
    same shortcut the original merkle_bench.py used to reach large N
    quickly. These entries are never read for their content, only to
    grow the tree, so their fields just need to be valid JSON matching
    the shape get_version_reviews' json.loads(leaf) expects."""
    with SqliteTree(reviews_db_path) as tree:
        for i in range(how_many):
            entry = {
                "reviewer": f"bg-user-{i}", "comment": "background filler review",
                "review": "ok", "time_received": "2026-01-01 00:00:00",
                "signer_id": hashlib.sha256(f"bg-{i}".encode()).hexdigest(),
                "developer_verified": False,
            }
            tree.append_entry(json.dumps(entry, sort_keys=True).encode("utf-8"))


def make_signed_review_payload(version_id: str) -> dict:
    reviewer_key = ed25519.Ed25519PrivateKey.generate()
    reviewer_name = f"user-{os.urandom(4).hex()}"
    payload = canonical_review_payload(version_id, reviewer_name, "Tree-growth review.", "ok")
    signature = reviewer_key.sign(payload)
    public_pem = reviewer_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    challenge = requests.get(f"{BASE_URL}/captcha/new", timeout=10).json()
    answer = captcha.debug_peek_answer(challenge["challenge_id"])
    return {
        "reviewer": reviewer_name, "comment": "Tree-growth review.", "review": "ok",
        "signer_public_key": public_pem, "signature": signature.hex(),
        "captcha_challenge_id": challenge["challenge_id"], "captcha_answer": answer,
    }


def pct(data, p):
    data = sorted(data)
    k = (len(data) - 1) * p
    f, c = int(k), min(int(k) + 1, len(data) - 1)
    return data[f] if f == c else data[f] + (data[c] - data[f]) * (k - f)


def main():
    app = create_app()
    t = threading.Thread(
        target=lambda: app.run(host=HOST, port=PORT, debug=False, use_reloader=False, threaded=True),
        daemon=True,
    )
    t.start()
    for _ in range(100):
        try:
            requests.get(f"{BASE_URL}/health-check", timeout=0.2)
            break
        except requests.exceptions.ConnectionError:
            time.sleep(0.1)
    else:
        print("Server never came up.", file=sys.stderr)
        sys.exit(1)

    print(f"updatemate_server running at {BASE_URL} (data dir: {_RUN_DIR})")
    version_id = register_version()
    reviews_db_path = os.path.join(_RUN_DIR, "merkle_data", f"{version_id}_reviews_tree.db")
    print(f"Registered version {version_id}\n")

    rows = []
    current_size = 0
    for target_n in CHECKPOINTS:
        to_add = target_n - current_size
        if to_add > 0:
            t0 = time.perf_counter()
            fill_background_entries(reviews_db_path, to_add)
            fill_elapsed = time.perf_counter() - t0
            current_size = target_n
            print(f"Filled to N={target_n} ({to_add} entries in {fill_elapsed:.1f}s)")

        read_latencies = []
        last_read_response_bytes = 0
        for _ in range(SAMPLES_PER_CHECKPOINT):
            t0 = time.perf_counter()
            r = requests.get(f"{BASE_URL}/software/version/{version_id}", timeout=60)
            read_latencies.append(time.perf_counter() - t0)
            r.raise_for_status()
            last_read_response_bytes = len(r.content)

        write_latencies = []
        for _ in range(SAMPLES_PER_CHECKPOINT):
            payload = make_signed_review_payload(version_id)
            t0 = time.perf_counter()
            r = post(f"/software/version/{version_id}/add_review", payload)
            write_latencies.append(time.perf_counter() - t0)
            if r.status_code != 201:
                raise RuntimeError(f"add_review failed ({r.status_code}): {r.text[:200]}")
        current_size += SAMPLES_PER_CHECKPOINT  # the writes above also grew the tree

        row = {
            "tree_size_n": target_n,
            "read_latency_p50_ms": round(pct(read_latencies, 0.50) * 1000, 3),
            "read_latency_p95_ms": round(pct(read_latencies, 0.95) * 1000, 3),
            "read_response_bytes": last_read_response_bytes,
            "write_latency_p50_ms": round(pct(write_latencies, 0.50) * 1000, 3),
            "write_latency_p95_ms": round(pct(write_latencies, 0.95) * 1000, 3),
        }
        rows.append(row)
        print(f"N={target_n:7d}  read p50={row['read_latency_p50_ms']:9.3f}ms  "
              f"write p50={row['write_latency_p50_ms']:7.3f}ms")

    out_path = os.path.join(RESULTS_DIR, "tree_growth.csv")
    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nResults written to {out_path}")


if __name__ == "__main__":
    main()
