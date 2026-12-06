"""
End-to-end HTTP load test of the real updatemate_server Flask application --
not pymerkle in isolation (see benchmarks/merkle_bench.py for that, and
Section 5.1 of the paper, which this script's results are meant to sit
alongside as a second, complementary evaluation).

This boots a real instance of updatemate_server.app.create_app() in a
background thread and drives it with actual HTTP requests via `requests`,
through the full real request path: routes.py's URL dispatch, auth.py's
Ed25519/RSA/EC signature verification, captcha.py's challenge generation and
PIL-rendered image response, and merkle.py's per-request SqliteTree
open/append/close cycle -- i.e. the complete server-side cost of a real
/add_review submission, not just the underlying tree's append() cost that
merkle_bench.py measures in isolation.

Three things are measured, each at increasing concurrency (1/2/4/8/16/32
simultaneous clients), 60 requests per (scenario, concurrency) cell:

  1. "read_baseline": GET /software/<name>/versions -- a pure read, no
     crypto, no CAPTCHA, no write. This isolates plain Flask/HTTP-stack
     overhead from everything scenario 2 and 3 add on top of it.
  2. "write_same_version": every concurrent client submits a signed,
     CAPTCHA-solved review for the *same* software version -- the
     "a bad update goes viral and many users react within the same window"
     case. All of these requests open/append/close the *same*
     {version_id}_reviews_tree.db SQLite file (merkle.py lines
     167-174), so this scenario specifically measures contention on that
     shared file under concurrent writers.
  3. "write_distinct_versions": every concurrent client submits a signed,
     CAPTCHA-solved review for a *different*, round-robin-assigned
     software version (20 are pre-registered before the test starts). Each
     request touches its own SQLite file, so this isolates "cost of
     concurrent review submissions in general" from "cost of contention on
     one specific version's file" -- the gap between scenario 2 and 3 *is*
     the same-file contention cost.

Every submitted review is signed with a FRESH Ed25519 keypair (one per
simulated reviewer, not one key reused across requests), matching how
distinct real users would each hold their own identity (Section 6.4 of the
paper) -- this also means auth.py's signature-verification cost is paid in
full on every single request, not cached or skipped.

The CAPTCHA step is driven the same way the project's own
demo_signed_binary.py and tests/signing_helpers.py drive it: a real HTTP GET
against /captcha/new (so the real PIL challenge-image rendering cost in
captcha.py is paid and measured), followed by captcha.debug_peek_answer() --
the test-only escape hatch the project's own authors built and documented
"so automated tests and the non-interactive demo script can simulate 'a
human solved the CAPTCHA' without an actual person reading the rendered
image" (captcha.py's own docstring). No server route exposes this answer;
nothing about the server's real attack surface is changed or bypassed by
using it here.

Scope, stated plainly, matching the paper's own habit of disclosing
limitations rather than leaving them implicit:
  - This is a single Flask process, `threaded=True`, no separate
    WSGI/multi-worker layer -- i.e. exactly how
    updatemate_server/src/updatemate_server/app.py:main() actually starts
    the server today, not a hypothetical production deployment.
  - The load-generating client runs in the SAME OS process (and therefore
    shares the same Python GIL) as the server under test, so the client's
    own per-request work (Ed25519 signing, JSON encoding) is not free with
    respect to the server's own CPU time. That client-side cost is small
    relative to the server's (one Ed25519 sign vs. PIL image rendering +
    PKCS7/X.509 parsing + SQLite open/append/close), but it is not zero,
    and is disclosed here rather than hidden.
  - Run on a 2-vCPU sandbox; absolute throughput numbers are specific to
    this machine, but the *shape* of the same-version vs. distinct-version
    gap, and of the degradation curve vs. concurrency, is what matters.

Run: python3 server_load_test.py
"""
import datetime
import hashlib
import json
import os
import statistics
import sys
import tempfile
import threading
import time
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed

_RUN_DIR = tempfile.mkdtemp(prefix="updatemate_load_test_")
os.chdir(_RUN_DIR)

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "up2date", "updatemate_server", "src"))
sys.path.insert(0, os.path.join(_HERE, "up2date", "updatemate_server", "tests"))

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from updatemate_server.app import create_app
from updatemate_server.auth import canonical_review_payload
from updatemate_server import captcha

HOST, PORT = "127.0.0.1", 5799
BASE_URL = f"http://{HOST}:{PORT}"
RESULTS_DIR = os.path.join(_HERE, "results")
os.makedirs(RESULTS_DIR, exist_ok=True)

N_VERSIONS = 20          # distinct pre-registered software versions
REQUESTS_PER_CELL = 60   # total requests fired per (scenario, concurrency) cell
CONCURRENCY_LEVELS = [1, 2, 4, 8, 16, 32]


def post(path, payload_dict):
    """Mirrors updatemate_client's real wire behavior (and
    demo_signed_binary.py's `post` helper): the client hands the server a
    json.dumps()'d string, which `requests` then encodes *again* as the
    JSON body, matching routes.py's `json.loads(request.get_json())`
    double-decode."""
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
    """Registers one distinct software version and returns its version_id."""
    dev_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = build_self_signed_code_signing_cert(
        dev_key, common_name=f"Demo Publisher {index}", org_name="UpdateMate Load Test"
    )
    binary_bytes = f"MZ...placeholder binary #{index}...".encode()
    raw_data_hex = authenticode_sign(dev_key, cert, binary_bytes)
    file_hash = hashlib.sha256(binary_bytes).hexdigest()
    product_name = f"LoadTestApp{index}"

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


def submit_one_review(version_id: str) -> float:
    """Builds a FRESH reviewer identity, solves a real CAPTCHA over real
    HTTP, and submits a signed review for `version_id`. Returns wall-clock
    seconds for the add_review POST only (the part being measured); CAPTCHA
    fetch/signing happen before the clock starts, so they don't pollute the
    per-request timing this script reports -- they are themselves real HTTP
    + real PIL-rendering costs, just not the number being isolated here."""
    reviewer_key = ed25519.Ed25519PrivateKey.generate()
    reviewer_name = f"user-{os.urandom(4).hex()}"
    comment = "Load-test review."
    review_label = "ok"

    payload = canonical_review_payload(version_id, reviewer_name, comment, review_label)
    signature = reviewer_key.sign(payload)
    public_pem = reviewer_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    # Real HTTP round trip against /captcha/new -- pays the real PIL
    # image-rendering cost -- then "solved" via the project's own
    # test-only escape hatch (captcha.debug_peek_answer), never a server
    # route, standing in for a human reading the rendered PNG.
    challenge = requests.get(f"{BASE_URL}/captcha/new", timeout=10).json()
    answer = captcha.debug_peek_answer(challenge["challenge_id"])

    review_payload = {
        "reviewer": reviewer_name,
        "comment": comment,
        "review": review_label,
        "signer_public_key": public_pem,
        "signature": signature.hex(),
        "captcha_challenge_id": challenge["challenge_id"],
        "captcha_answer": answer,
    }

    t0 = time.perf_counter()
    r = post(f"/software/version/{version_id}/add_review", review_payload)
    elapsed = time.perf_counter() - t0
    if r.status_code != 201:
        raise RuntimeError(f"add_review failed ({r.status_code}): {r.text[:300]}")
    return elapsed


def read_one(product_name: str) -> float:
    t0 = time.perf_counter()
    r = requests.get(f"{BASE_URL}/software/{product_name}/versions", timeout=30)
    elapsed = time.perf_counter() - t0
    r.raise_for_status()
    return elapsed


def run_cell(scenario: str, concurrency: int, version_ids):
    """Fires REQUESTS_PER_CELL requests at `concurrency` simultaneous
    workers for one scenario, and returns (latencies_s, wall_clock_s)."""
    n = REQUESTS_PER_CELL

    def task(i):
        if scenario == "read_baseline":
            name = version_ids[i % len(version_ids)].split("-")[0]
            return read_one(name)
        elif scenario == "write_same_version":
            return submit_one_review(version_ids[0])
        elif scenario == "write_distinct_versions":
            return submit_one_review(version_ids[i % len(version_ids)])
        else:
            raise ValueError(scenario)

    latencies = []
    wall_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(task, i) for i in range(n)]
        for f in as_completed(futures):
            latencies.append(f.result())
    wall_elapsed = time.perf_counter() - wall_start
    return latencies, wall_elapsed


def pct(data, p):
    data = sorted(data)
    k = (len(data) - 1) * p
    f, c = int(k), min(int(k) + 1, len(data) - 1)
    if f == c:
        return data[f]
    return data[f] + (data[c] - data[f]) * (k - f)


def main():
    app = create_app()
    server_thread = threading.Thread(
        target=lambda: app.run(host=HOST, port=PORT, debug=False, use_reloader=False, threaded=True),
        daemon=True,
    )
    server_thread.start()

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
    print(f"Done. Example version_id: {version_ids[0]}\n")

    rows = []
    for scenario in ["read_baseline", "write_same_version", "write_distinct_versions"]:
        for c in CONCURRENCY_LEVELS:
            latencies, wall = run_cell(scenario, c, version_ids)
            throughput = REQUESTS_PER_CELL / wall
            row = {
                "scenario": scenario,
                "concurrency": c,
                "n_requests": REQUESTS_PER_CELL,
                "wall_clock_s": round(wall, 4),
                "throughput_req_per_s": round(throughput, 2),
                "latency_mean_ms": round(statistics.mean(latencies) * 1000, 3),
                "latency_p50_ms": round(pct(latencies, 0.50) * 1000, 3),
                "latency_p95_ms": round(pct(latencies, 0.95) * 1000, 3),
                "latency_p99_ms": round(pct(latencies, 0.99) * 1000, 3),
                "latency_max_ms": round(max(latencies) * 1000, 3),
            }
            rows.append(row)
            print(f"[{scenario:24s}] concurrency={c:3d}  "
                  f"throughput={throughput:7.2f} req/s  "
                  f"p50={row['latency_p50_ms']:8.2f}ms  p95={row['latency_p95_ms']:8.2f}ms")

    out_path = os.path.join(RESULTS_DIR, "server_load_test.csv")
    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nResults written to {out_path}")


if __name__ == "__main__":
    main()
