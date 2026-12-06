import csv, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams.update({"font.size": 9, "figure.dpi": 200})
OUT = "/home/claude/load_test/figures"
os.makedirs(OUT, exist_ok=True)

with open("/home/claude/load_test/results/tree_growth.csv") as f:
    rows = list(csv.DictReader(f))

rows.sort(key=lambda r: int(r["tree_size_n"]))
n = [int(r["tree_size_n"]) for r in rows]
read_p50 = [float(r["read_latency_p50_ms"]) for r in rows]
write_p50 = [float(r["write_latency_p50_ms"]) for r in rows]

fig, ax = plt.subplots(figsize=(5.0, 3.6))
ax.plot(n, read_p50, marker="o", label="Read (get_version_reviews, O(N))", markersize=4)
ax.plot(n, write_p50, marker="s", label="Write (add_review, O(1))", markersize=4)

ax.set_xlabel("Review tree size $N$ (entries)")
ax.set_ylabel("Median latency (ms)")
ax.set_xscale("log")
ax.set_yscale("log")
ax.grid(True, which="both", alpha=0.3)
ax.legend(fontsize=7, loc="upper left")

fig.tight_layout()
fig.savefig(f"{OUT}/tree_growth.pdf")
print(f"Saved to {OUT}/tree_growth.pdf")
