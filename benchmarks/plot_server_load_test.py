import csv, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams.update({"font.size": 9, "figure.dpi": 200})
OUT = "/home/claude/load_test/figures"
os.makedirs(OUT, exist_ok=True)

with open("/home/claude/load_test/results/server_load_test.csv") as f:
    rows = list(csv.DictReader(f))

scenarios = {
    "read_baseline": ("Read (GET /software/.../versions)", "o"),
    "write_same_version": ("Write — same version (contention)", "s"),
    "write_distinct_versions": ("Write — distinct versions", "^"),
}

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.5, 3.4))

for key, (label, marker) in scenarios.items():
    sub = [r for r in rows if r["scenario"] == key]
    sub.sort(key=lambda r: int(r["concurrency"]))
    c = [int(r["concurrency"]) for r in sub]
    thr = [float(r["throughput_req_per_s"]) for r in sub]
    p50 = [float(r["latency_p50_ms"]) for r in sub]
    ax1.plot(c, thr, marker=marker, label=label)
    ax2.plot(c, p50, marker=marker, label=label)

ax1.set_xscale("log", base=2)
ax1.set_xlabel("Concurrent clients")
ax1.set_ylabel("Throughput (req/s)")
ax1.grid(True, which="both", alpha=0.3)
ax1.legend(fontsize=6.5, loc="best")

ax2.set_xscale("log", base=2)
ax2.set_yscale("log")
ax2.set_xlabel("Concurrent clients")
ax2.set_ylabel("Median latency (ms)")
ax2.grid(True, which="both", alpha=0.3)

fig.tight_layout()
fig.savefig(f"{OUT}/server_load_test.pdf")
print(f"Saved to {OUT}/server_load_test.pdf")
