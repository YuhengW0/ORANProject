#!/usr/bin/env python3
# analyze_results_v11.py
"""
O-RAN FSM 攔截器 v1.1 延伸實驗結果分析腳本

在 v1.0 analyze_results.py 完整報告之後，追加 v1.1 延伸防禦統計區塊。
不修改 analyze_results.py，保持 v1.0 相容。

用法：
  python analyze_results_v11.py
  python analyze_results_v11.py <path/to/results.jsonl>
"""

import sys
from collections import defaultdict
from pathlib import Path

from analyze_results import analyze, load_records

# v1.1 攔截原因標籤（格式與 v1.0 reason_labels 一致：繁體 + 英文括號）
V11_REASON_LABELS = {
    "replay_stale_timestamp":   "重播-過期時間戳 (Replay Stale Timestamp)",
    "replay_duplicate_seq":     "重播-重複序號 (Replay Duplicate Seq)",
    "replay_future_timestamp":  "重播-未來時間戳 (Replay Future Timestamp)",
    "unauthorized_ran_function": "訂閱越權-RAN ID (Unauthorized RAN Function)",
    "unauthorized_action_type":  "訂閱越權-動作 (Unauthorized Action Type)",
    "anomaly_kpi":              "KPI 異常偵測 (KPI Anomaly Detection)",
    "session_limit":            "Session 上限 (Session Limit)",
}

V11_REASON_KEYS = set(V11_REASON_LABELS)


def analyze_v11(records: list[dict]) -> None:
    """輸出 v1.1 延伸防禦統計（版式對齊 v1.0 【攔截原因分佈】）"""
    by_reason: dict[str, int] = defaultdict(int)
    for r in records:
        if not r.get("allowed", True):
            reason = r.get("reason") or "fsm_violation"
            if reason in V11_REASON_KEYS:
                by_reason[reason] += 1

    if not by_reason:
        return

    v11_total = sum(by_reason.values())
    blocked = sum(1 for r in records if not r.get("allowed", True))

    print(f"\n{'【v1.1 延伸防禦攔截統計】':}")
    for reason, count in sorted(by_reason.items(), key=lambda x: -x[1]):
        label = V11_REASON_LABELS.get(reason, reason)
        pct = count / v11_total if v11_total else 0
        bar = "█" * int(pct * 30)
        print(f"  {label:<45} {count:>5} 次  ({pct:.1%})  {bar}")

    print()
    print("=" * 62)
    print("  v1.1 結論：延伸防禦攔截次數  =", v11_total)
    print("            占全部攔截比例      =", f"{v11_total/blocked:.1%}" if blocked else "N/A")
    print("=" * 62)
    print()
    print("  Hint: run 'python visualize_results.py' for charts (logs/charts/).")
    print()


def main() -> None:
    log_path = sys.argv[1] if len(sys.argv) > 1 else "logs/results.jsonl"
    p = Path(log_path)
    if not p.exists():
        print(f"Error: '{log_path}' not found.")
        print("  Hint: run 'docker compose up' first, then re-run this script.")
        sys.exit(1)

    records = load_records(str(p))
    print(f"Loaded {len(records)} records from '{log_path}'")
    analyze(records)
    analyze_v11(records)


if __name__ == "__main__":
    main()
