#!/usr/bin/env python3
# visualize_results.py
"""
O-RAN FSM 攔截器實驗結果視覺化

讀取 logs/results.jsonl，產生防禦效果圖表至 logs/charts/：
  - 混淆矩陣（TP/FN/FP/TN）
  - 各攻擊類別 Recall 對比（應攔截 vs 正確攔截）
  - 攔截原因分佈
  - 處理延遲分佈
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
    from matplotlib import font_manager
except ImportError:
    print("Error: matplotlib not installed.")
    print("  Hint: pip install matplotlib")
    sys.exit(1)

from analyze_results import load_records
from eval_ground_truth import ATTACK_LABELS, evaluate_defense, has_src_field

REASON_LABELS = {
    "rate_limit":                  "速率超限 (DoS Flooding)",
    "malformed":                   "畸形封包 (Malformed Packet)",
    "fsm_violation":               "狀態機違規 (FSM Violation)",
    "replay_stale_timestamp":      "重播-過期時間戳 (Replay Stale Timestamp)",
    "replay_duplicate_seq":        "重播-重複序號 (Replay Duplicate Seq)",
    "unauthorized_ran_function":   "訂閱越權-RAN ID (Unauthorized RAN Function)",
    "unauthorized_action_type":    "訂閱越權-動作 (Unauthorized Action Type)",
    "anomaly_kpi":                 "KPI 異常偵測 (KPI Anomaly Detection)",
    "session_limit":               "Session 上限 (Session Limit)",
}


def setup_chinese_font() -> None:
    candidates = [
        "Microsoft JhengHei",
        "Microsoft YaHei",
        "PingFang TC",
        "Noto Sans CJK TC",
        "SimHei",
        "WenQuanYi Micro Hei",
    ]
    available = {f.name for f in font_manager.fontManager.ttflist}
    for name in candidates:
        if name in available:
            plt.rcParams["font.sans-serif"] = [name, "DejaVu Sans"]
            plt.rcParams["axes.unicode_minus"] = False
            return
    plt.rcParams["axes.unicode_minus"] = False


def plot_confusion_matrix(records: list[dict], out_dir: Path) -> None:
    dm, _ = evaluate_defense(records)
    if dm.tp + dm.fn + dm.fp + dm.tn == 0:
        return

    matrix = [[dm.tp, dm.fn], [dm.fp, dm.tn]]
    labels = [["TP\n應攔截且已攔截", "FN\n應攔截但漏放"],
              ["FP\n誤攔正常", "TN\n正常且放行"]]
    colors = [["#27ae60", "#e67e22"], ["#e74c3c", "#3498db"]]

    fig, ax = plt.subplots(figsize=(7, 6))
    for i in range(2):
        for j in range(2):
            val = matrix[i][j]
            ax.add_patch(mpatches.FancyBboxPatch(
                (j, 1 - i), 0.85, 0.85,
                boxstyle="round,pad=0.02",
                facecolor=colors[i][j], alpha=0.75, edgecolor="white", linewidth=2,
            ))
            ax.text(j + 0.425, 1 - i + 0.55, labels[i][j],
                    ha="center", va="center", fontsize=10, color="white", fontweight="bold")
            ax.text(j + 0.425, 1 - i + 0.25, str(val),
                    ha="center", va="center", fontsize=22, color="white", fontweight="bold")

    ax.set_xlim(0, 2)
    ax.set_ylim(0, 2)
    ax.set_xticks([0.425, 1.425])
    ax.set_xticklabels(["預測：攔截", "預測：放行"], fontsize=11)
    ax.set_yticks([0.425, 1.425])
    ax.set_yticklabels(["實際：正常", "實際：惡意"], fontsize=11)
    ax.set_title(
        f"防禦效果混淆矩陣\n"
        f"Recall={dm.recall:.1%}  Precision={dm.precision:.1%}  "
        f"應攔截={dm.should_block_total}  實際攔截={dm.blocked}"
        if has_src_field(records) else
        f"防禦效果混淆矩陣（部分）\n"
        f"已確認 TP={dm.tp}  實際攔截={dm.blocked}  （缺少 src，Recall 不可算）",
        fontsize=13,
    )
    ax.axis("off")
    fig.tight_layout()
    fig.savefig(out_dir / "confusion_matrix.png", dpi=150)
    plt.close(fig)
    print(f"  → {out_dir / 'confusion_matrix.png'}")


def plot_attack_recall(records: list[dict], out_dir: Path) -> None:
    dm, _ = evaluate_defense(records)
    attack_ids = [
        k for k in dm.by_attack
        if k not in ("BENIGN", "UNKNOWN") and dm.by_attack[k]["should_block"] > 0
    ]
    if not attack_ids:
        return

    attack_ids.sort()
    labels = [ATTACK_LABELS.get(a, a).split(" (")[0] for a in attack_ids]
    should_block = [dm.by_attack[a]["should_block"] for a in attack_ids]
    tp_vals = [dm.by_attack[a]["tp"] for a in attack_ids]
    fn_vals = [dm.by_attack[a]["fn"] for a in attack_ids]
    recalls = [tp / sb if sb else 0 for tp, sb in zip(tp_vals, should_block)]

    x = range(len(labels))
    width = 0.35
    fig, ax1 = plt.subplots(figsize=(11, 5))

    bars1 = ax1.bar([i - width / 2 for i in x], should_block, width,
                    label="應攔截 (Ground Truth)", color="#95a5a6", alpha=0.8)
    bars2 = ax1.bar([i + width / 2 for i in x], tp_vals, width,
                    label="正確攔截 (TP)", color="#27ae60", alpha=0.9)
    ax1.set_ylabel("訊息數")
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(labels, rotation=15, ha="right")
    ax1.legend(loc="upper left")

    for bar in bars1:
        h = bar.get_height()
        if h > 0:
            ax1.text(bar.get_x() + bar.get_width() / 2, h + 0.3,
                     str(int(h)), ha="center", va="bottom", fontsize=9)
    for bar in bars2:
        h = bar.get_height()
        if h > 0:
            ax1.text(bar.get_x() + bar.get_width() / 2, h + 0.3,
                     str(int(h)), ha="center", va="bottom", fontsize=9)

    ax2 = ax1.twinx()
    ax2.plot(list(x), recalls, "o-", color="#e67e22", linewidth=2, markersize=8,
             label="攔截成功率 (Recall)")
    ax2.set_ylim(0, 1.15)
    ax2.set_ylabel("Recall")
    ax2.legend(loc="upper right")

    for i, (r, fn) in enumerate(zip(recalls, fn_vals)):
        ax2.annotate(f"{r:.0%}", (i, r), textcoords="offset points",
                     xytext=(0, 8), ha="center", fontsize=9, color="#e67e22")
        if fn > 0:
            ax1.text(i, max(should_block[i], tp_vals[i]) + 1.5,
                     f"漏放{fn}", ha="center", fontsize=8, color="#c0392b")

    ax1.set_title("各攻擊類別：應攔截 vs 正確攔截（攔截成功率）", fontsize=13)
    fig.tight_layout()
    fig.savefig(out_dir / "attack_recall.png", dpi=150)
    plt.close(fig)
    print(f"  → {out_dir / 'attack_recall.png'}")


def plot_block_reason_pie(records: list[dict], out_dir: Path) -> None:
    blocked = [r for r in records if not r.get("allowed", True)]
    if not blocked:
        return
    by_reason: dict[str, int] = defaultdict(int)
    for r in blocked:
        reason = r.get("reason") or "fsm_violation"
        by_reason[reason] += 1

    labels = [REASON_LABELS.get(k, k) for k in by_reason]
    sizes = list(by_reason.values())
    colors = plt.cm.Set3(range(len(sizes)))

    fig, ax = plt.subplots(figsize=(9, 6))
    ax.pie(sizes, labels=labels, autopct="%1.1f%%", colors=colors, startangle=140)
    ax.set_title(f"攔截原因分佈（共 {len(blocked)} 次攔截）", fontsize=14)
    fig.tight_layout()
    fig.savefig(out_dir / "block_reason_pie.png", dpi=150)
    plt.close(fig)
    print(f"  → {out_dir / 'block_reason_pie.png'}")


def plot_latency_histogram(records: list[dict], out_dir: Path) -> None:
    allowed_lat = [r["latency_ms"] for r in records if r.get("allowed", True)]
    blocked_lat = [r["latency_ms"] for r in records if not r.get("allowed", True)]
    if not records:
        return

    fig, ax = plt.subplots(figsize=(9, 5))
    bins = 30
    if allowed_lat:
        ax.hist(allowed_lat, bins=bins, alpha=0.6, label="允許通過", color="#2ecc71")
    if blocked_lat:
        ax.hist(blocked_lat, bins=bins, alpha=0.6, label="攔截", color="#e74c3c")
    ax.set_xlabel("延遲 (ms)")
    ax.set_ylabel("訊息數量")
    ax.set_title("攔截器處理延遲分佈")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / "latency_histogram.png", dpi=150)
    plt.close(fig)
    print(f"  → {out_dir / 'latency_histogram.png'}")


def plot_defense_summary(records: list[dict], out_dir: Path) -> None:
    """拦截率 vs 拦截成功率 对比图，避免概念混淆"""
    dm, _ = evaluate_defense(records)
    src_ok = has_src_field(records)
    fig, ax = plt.subplots(figsize=(8, 5))

    metrics = ["攔截率\n(運行統計)", "攔截成功率\n(Recall)", "精確率\n(Precision)"]
    recall_val = dm.recall if src_ok else None
    precision_val = dm.precision if (src_ok or dm.fp == 0) else None
    values = [dm.block_rate, recall_val, precision_val if precision_val is not None else (1.0 if dm.tp and not dm.fp else 0.0)]
    colors = ["#3498db", "#27ae60", "#9b59b6"]

    bars = ax.bar(metrics, [v if v is not None else 0 for v in values],
                  color=colors, alpha=0.85, width=0.5)
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("比率")
    ax.set_title(
        f"核心指標對比\n"
        f"總訊息={dm.total}  應攔截={dm.should_block_total}  "
        f"實際攔截={dm.blocked}  TP={dm.tp}  FN={dm.fn}  FP={dm.fp}",
        fontsize=12,
    )
    for bar, val in zip(bars, values):
        label = f"{val:.1%}" if val is not None else "N/A"
        height = val if val is not None else 0
        ax.text(bar.get_x() + bar.get_width() / 2, height + 0.02,
                label, ha="center", va="bottom", fontsize=12, fontweight="bold")

    note = "攔截率 = blocked/total；攔截成功率 = TP/(TP+FN)，兩者概念不同"
    if not has_src_field(records):
        note += "\n（当前日志缺少 src，Recall 无法精确计算）"
    ax.text(0.5, -0.18, note, transform=ax.transAxes, ha="center",
            fontsize=9, color="#666666")

    fig.tight_layout()
    fig.savefig(out_dir / "defense_summary.png", dpi=150, bbox_inches="tight")
    plt.close(fig)
    print(f"  → {out_dir / 'defense_summary.png'}")


def main() -> None:
    setup_chinese_font()
    log_path = sys.argv[1] if len(sys.argv) > 1 else "logs/results.jsonl"
    p = Path(log_path)
    if not p.exists():
        print(f"Error: '{log_path}' not found.")
        print("  Hint: run 'docker compose up' first, then re-run this script.")
        sys.exit(1)

    records = load_records(str(p))
    if not records:
        print("No records found in log file.")
        sys.exit(0)

    out_dir = Path("logs/charts")
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Loaded {len(records)} records from '{log_path}'")
    print(f"Writing charts to '{out_dir}/' ...")
    plot_defense_summary(records, out_dir)
    plot_confusion_matrix(records, out_dir)
    plot_attack_recall(records, out_dir)
    plot_block_reason_pie(records, out_dir)
    plot_latency_histogram(records, out_dir)
    print("Done.")


if __name__ == "__main__":
    main()
