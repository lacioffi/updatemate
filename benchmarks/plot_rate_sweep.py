import csv, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams.update({"font.size": 9, "figure.dpi": 200})
OUT = "/home/claude/load_test/figures"
os.makedirs(OUT, exist_ok=True)

with open("/home/claude/load_test/results/rate_sweep.csv") as f:
    rows = list(csv.DictReader(f))

scenarios = {
    "read": ("Read (GET /software/.../versions)", "o"),
    "write_same_version": ("Write — same version", "s"),
    "write_distinct_versions": ("Write — distinct versions", "^"),
}

fig, ax = plt.subplots(figsize=(5.0, 3.6))

for key, (label, marker) in scenarios.items():
    sub = [r for r in rows if r["scenario"] == key]
    sub.sort(key=lambda r: float(r["offered_rate_req_s"]))
    rate = [float(r["offered_rate_req_s"]) for r in sub]
    p50 = [float(r["latency_p50_ms"]) for r in sub]
    ax.plot(rate, p50, marker=marker, label=label, markersize=4)

ax.set_xlabel("Offered rate (req/s)")
ax.set_ylabel("Median latency (ms)")
ax.set_xscale("log")
ax.set_yscale("log")
ax.grid(True, which="both", alpha=0.3)
ax.legend(fontsize=7, loc="upper left")

fig.tight_layout()
fig.savefig(f"{OUT}/rate_sweep.pdf")
print(f"Saved to {OUT}/rate_sweep.pdf")
