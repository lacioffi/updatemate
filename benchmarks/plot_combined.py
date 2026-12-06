import csv, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams.update({"font.size": 9, "figure.dpi": 200})
OUT = "/home/claude/load_test/figures"
os.makedirs(OUT, exist_ok=True)

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.5, 3.4))

with open("/home/claude/load_test/results/rate_sweep.csv") as f:
    rows = list(csv.DictReader(f))
scenarios = {
    "read": ("Read", "o"),
    "write_same_version": ("Write — same version", "s"),
    "write_distinct_versions": ("Write — distinct versions", "^"),
}
for key, (label, marker) in scenarios.items():
    sub = [r for r in rows if r["scenario"] == key]
    sub.sort(key=lambda r: float(r["offered_rate_req_s"]))
    rate = [float(r["offered_rate_req_s"]) for r in sub]
    p50 = [float(r["latency_p50_ms"]) for r in sub]
    ax1.plot(rate, p50, marker=marker, label=label, markersize=4)
ax1.set_xlabel("Offered rate (req/s)")
ax1.set_ylabel("Median latency (ms)")
ax1.set_xscale("log")
ax1.set_yscale("log")
ax1.grid(True, which="both", alpha=0.3)
ax1.legend(fontsize=6.5, loc="upper left")

with open("/home/claude/load_test/results/tree_growth.csv") as f:
    rows2 = list(csv.DictReader(f))
rows2.sort(key=lambda r: int(r["tree_size_n"]))
n = [int(r["tree_size_n"]) for r in rows2]
read_p50 = [float(r["read_latency_p50_ms"]) for r in rows2]
write_p50 = [float(r["write_latency_p50_ms"]) for r in rows2]
ax2.plot(n, read_p50, marker="o", label="Read (O(N))", markersize=4)
ax2.plot(n, write_p50, marker="s", label="Write (O(1))", markersize=4)
ax2.set_xlabel("Review tree size $N$")
ax2.set_ylabel("Median latency (ms)")
ax2.set_xscale("log")
ax2.set_yscale("log")
ax2.grid(True, which="both", alpha=0.3)
ax2.legend(fontsize=6.5, loc="upper left")

fig.tight_layout()
fig.savefig(f"{OUT}/server_eval_combined.pdf")
print(f"Saved to {OUT}/server_eval_combined.pdf")
