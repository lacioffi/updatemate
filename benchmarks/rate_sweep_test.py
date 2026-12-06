"""
Open-loop, offered-rate load test of the real updatemate_server Flask
application (replaces the earlier closed-loop "N concurrent clients"
version of this test, which conflated the thread-pool size with the
offered load and was awkward to reason about).

Here the client controls the one variable that actually matters -- the
rate at which new requests are *dispatched*, in requests/second -- and
fires requests at that fixed rate regardless of how fast the server
answers (open-loop): if the server falls behind, requests simply queue up
and their latency grows, which is exactly the signal we want. This is the
standard way to answer "what happens as offered load increases," and it
reports directly in the paper's own units (requests/sec vs. latency)
instead of an abstract thread count.

Three scenarios, each swept across the SAME list of offered rates so they
are directly comparable:
  - "read": GET /software/<name>/versions -- pure read, no crypto, no
    CAPTCHA, no write.
  - "write_same_version": every dispatched request is a signed,
    CAPTCHA-solved review for the SAME software version (all writers
    contend on one on-disk SQLite file).
  - "write_distinct_versions": every dispatched request targets a
    different, round-robin-assigned one of 20 pre-registered versions (no
    file is shared between concurrent writers).

Every review-signing and CAPTCHA-solving step happens BEFORE the timed
phase for a given (scenario, rate) point -- payloads are fully prepared in
advance and just popped off a queue during the timed dispatch loop, so
client-side prep work (which is real but small -- see server_load_test.py's
component breakdown: 0.12ms to sign) never pollutes the offered-rate
timing or steals CPU from the dispatch loop's own precision.

Output: results/rate_sweep.csv (one row per scenario x rate), plotted by
plot_rate_sweep.py as requests/sec (x) vs. latency (y) per scenario.

Run: python3 rate_sweep_test.py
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
from concurrent.futures import ThreadPoolExecutor

_RUN_DIR = tempfile.mkdtemp(prefix="updatemate_rate_sweep_")
os.chdir(_RUN_DIR)

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "up2date", "updatemate_server", "src"))

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from updatemate_server.app import create_app
from updatemate_server.auth import canonical_review_payload
from updatemate_server import captcha

HOST, PORT = "127.0.0.1", 5801
BASE_URL = f"http://{HOST}:{PORT}"
RESULTS_DIR = os.path.join(_HERE, "results")
os.makedirs(RESULTS_DIR, exist_ok=True)

N_VERSIONS = 20
RATES = [1, 2, 5, 10, 20, 40, 60, 80, 100, 130, 160, 200, 260, 320]


def count_for_rate(rate):
    if rate <= 5:
        return 15
    if rate <= 40:
        return 30
    return 50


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


def register_version(index: int) -> str:
    dev_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = build_self_signed_code_signing_cert(
        dev_key, common_name=f"Demo Publisher {index}", org_name="UpdateMate Rate Sweep"
    )
    binary_bytes = f"MZ...placeholder binary #{index}...".encode()
    raw_data_hex = authenticode_sign(dev_key, cert, binary_bytes)
    file_hash = hashlib.sha256(binary_bytes).hexdigest()
    product_name = f"RateSweepApp{index}"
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


def make_signed_review_payload(version_id: str) -> dict:
    """Builds a fully signed, CAPTCHA-solved review payload ready to POST.
    All of this (signing, the real HTTP /captcha/new round trip) happens
    OUTSIDE the timed dispatch loop -- see module docstring."""
    reviewer_key = ed25519.Ed25519PrivateKey.generate()
    reviewer_name = f"user-{os.urandom(4).hex()}"
    payload = canonical_review_payload(version_id, reviewer_name, "Rate-sweep review.", "ok")
    signature = reviewer_key.sign(payload)
    public_pem = reviewer_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    challenge = requests.get(f"{BASE_URL}/captcha/new", timeout=10).json()
    answer = captcha.debug_peek_answer(challenge["challenge_id"])
    return {
        "reviewer": reviewer_name, "comment": "Rate-sweep review.", "review": "ok",
        "signer_public_key": public_pem, "signature": signature.hex(),
        "captcha_challenge_id": challenge["challenge_id"], "captcha_answer": answer,
    }


def timed_post_review(version_id: str, payload: dict) -> float:
    t0 = time.perf_counter()
    r = post(f"/software/version/{version_id}/add_review", payload)
    elapsed = time.perf_counter() - t0
    if r.status_code != 201:
        raise RuntimeError(f"add_review failed ({r.status_code}): {r.text[:200]}")
    return elapsed


def timed_read(product_name: str) -> float:
    t0 = time.perf_counter()
    r = requests.get(f"{BASE_URL}/software/{product_name}/versions", timeout=30)
    elapsed = time.perf_counter() - t0
    r.raise_for_status()
    return elapsed


def open_loop_dispatch(rate: float, n: int, task_fn, arg_for_index):
    """Fires `task_fn(arg_for_index(i))` exactly `n` times at a fixed
    inter-arrival interval of 1/rate seconds, WITHOUT waiting for one
    call to finish before dispatching the next (open-loop): if the
    server can't keep up, work queues up in the thread pool and that
    queueing shows up as latency, which is the point."""
    interval = 1.0 / rate
    workers = min(300, max(50, int(rate * 2) + 10))
    pool = ThreadPoolExecutor(max_workers=workers)
    futures = []
    t_start = time.perf_counter()
    for i in range(n):
        target = t_start + i * interval
        now = time.perf_counter()
        if target > now:
            time.sleep(target - now)
        futures.append(pool.submit(task_fn, arg_for_index(i)))
    latencies = [f.result() for f in futures]
    pool.shutdown(wait=True)
    return latencies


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
    print(f"Pre-registering {N_VERSIONS} software versions...")
    version_ids = [register_version(i) for i in range(N_VERSIONS)]
    print("Done.\n")

    rows = []
    for scenario in ["read", "write_same_version", "write_distinct_versions"]:
        for rate in RATES:
            n = count_for_rate(rate)

            if scenario == "read":
                def arg_for_index(i):
                    return version_ids[i % len(version_ids)].split("-")[0]
                latencies = open_loop_dispatch(rate, n, timed_read, arg_for_index)

            else:
                # Pre-build all n signed+CAPTCHA-solved payloads BEFORE the
                # timed phase (see make_signed_review_payload's docstring).
                if scenario == "write_same_version":
                    targets = [version_ids[0]] * n
                else:
                    targets = [version_ids[i % len(version_ids)] for i in range(n)]
                prepared = [(vid, make_signed_review_payload(vid)) for vid in targets]

                def arg_for_index(i, _prepared=prepared):
                    return _prepared[i]

                def task(arg):
                    vid, payload = arg
                    return timed_post_review(vid, payload)

                latencies = open_loop_dispatch(rate, n, task, arg_for_index)

            row = {
                "scenario": scenario,
                "offered_rate_req_s": rate,
                "n_requests": n,
                "latency_mean_ms": round(statistics.mean(latencies) * 1000, 3),
                "latency_p50_ms": round(pct(latencies, 0.50) * 1000, 3),
                "latency_p95_ms": round(pct(latencies, 0.95) * 1000, 3),
                "latency_p99_ms": round(pct(latencies, 0.99) * 1000, 3),
                "latency_max_ms": round(max(latencies) * 1000, 3),
            }
            rows.append(row)
            print(f"[{scenario:24s}] rate={rate:4d} req/s  "
                  f"p50={row['latency_p50_ms']:8.2f}ms  p95={row['latency_p95_ms']:9.2f}ms  "
                  f"p99={row['latency_p99_ms']:9.2f}ms")

    out_path = os.path.join(RESULTS_DIR, "rate_sweep.csv")
    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nResults written to {out_path}")


if __name__ == "__main__":
    main()
