#!/usr/bin/env python3
# analyze_results.py
"""
O-RAN FSM 攔截器安全實驗結果分析腳本

讀取 logs/results.jsonl 並生成完整評估報告，核心指標：
  - 攔截率 (Block Rate)         — 實際攔截 / 總訊息（運行統計，≠ 防禦成功率）
  - 攔截成功率 (Recall)       — 正確攔截惡意訊息 / 應攔截惡意訊息（Ground Truth 對比）
  - 精確率 (Precision)        — 正確攔截 / 實際攔截
  - 混淆矩陣 TP / FN / FP / TN

用法：
  python analyze_results.py                    # 讀取預設路徑 logs/results.jsonl
  python analyze_results.py <path/to/results.jsonl>
"""

import json
import sys
from collections import defaultdict
from pathlib import Path

from eval_ground_truth import ATTACK_LABELS, DefenseMetrics, evaluate_defense, has_src_field


def load_records(path: str) -> list[dict]:
    records = []
    with open(path) as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as e:
                print(f"  [warn] line {lineno} skipped: {e}", file=sys.stderr)
    return records


def _pct(n: int, d: int) -> str:
    return f"{n/d:.1%}" if d else "N/A"


def _print_defense_section(dm: DefenseMetrics, src_available: bool) -> None:
    print(f"\n{'【防禦效果評估（Ground Truth 對比）】':}")
    print("  指標定義：")
    print("    攔截率     = 實際攔截數 / 總訊息數（運行統計，非防禦成功率）")
    print("    攔截成功率 = 正確攔截的惡意訊息 / 應攔截惡意訊息（Recall / 檢出率）")
    print("    精確率     = 正確攔截 / 實際攔截（Precision）")
    print("    誤攔率     = 誤攔正常訊息 / 正常訊息（False Block Rate）")

    if not src_available:
        print()
        print("  [注意] 日誌缺少 src 欄位，僅能從攔截原因反推「已確認 TP」。")
        print("         漏放 (FN) / 誤攔 (FP) / Recall 需重新跑實驗後才能精確計算。")
        print("         （需更新攔截器 Metrics，記錄 src / payload）")

    print()
    print(f"  {'─'*56}")
    print(f"  混淆矩陣（基於 Ground Truth）")
    print(f"  {'─'*56}")
    print(f"  應攔截且已攔截 (TP)     : {dm.tp:>6}")
    print(f"  應攔截但未攔截 (FN)     : {dm.fn:>6}  ← 漏放惡意訊息")
    if src_available:
        print(f"  不應攔截且已放行 (TN)   : {dm.tn:>6}")
        print(f"  不應攔截但被攔截 (FP)   : {dm.fp:>6}  ← 誤攔正常訊息")
    else:
        print(f"  不應攔截且已放行 (TN)   :    N/A  （需 src 欄位）")
        print(f"  不應攔截但被攔截 (FP)   :    N/A  （需 src 欄位）")
    if dm.unknown:
        print(f"  無法判定 (Unknown)      : {dm.unknown:>6}")

    print()
    print(f"  {'─'*56}")
    print(f"  核心對比")
    print(f"  {'─'*56}")
    print(f"  應攔截惡意訊息 (Ground Truth) : {dm.should_block_total:>6}")
    print(f"  實際攔截訊息                  : {dm.blocked:>6}")
    print(f"  正確攔截 (TP)                 : {dm.tp:>6}")
    print()
    if src_available:
        print(f"  攔截成功率 (Recall)           : {_pct(dm.tp, dm.should_block_total):>8}")
        print(f"  精確率 (Precision)            : {_pct(dm.tp, dm.tp + dm.fp):>8}")
        print(f"  誤攔率 (FPR)                  : {_pct(dm.fp, dm.fp + dm.tn):>8}")
        print(f"  整體準確率 (Accuracy)         : {_pct(dm.tp + dm.tn, dm.tp + dm.fn + dm.fp + dm.tn):>8}")
    else:
        confirmed_recall = dm.tp / dm.blocked if dm.blocked else 0
        print(f"  攔截成功率 (Recall)           :    N/A  （需 src，無法判定漏放）")
        print(f"  已確認 TP / 實際攔截          : {_pct(dm.tp, dm.blocked):>8}  （攔截中屬攻擊的比例）")
        print(f"  精確率 (Precision)            : {_pct(dm.tp, dm.tp + dm.fp) if dm.fp else '100.0%':>8}")

    # 各攻击类别对比
    attack_ids = [k for k in dm.by_attack if k not in ("BENIGN", "UNKNOWN")]
    attack_ids.sort()
    if attack_ids:
        print()
        print(f"  {'─'*56}")
        print(f"  各攻擊類別：應攔截 vs 正確攔截")
        print(f"  {'─'*56}")
        header = f"  {'攻擊類別':<28} {'應攔截':>6} {'TP':>5} {'FN':>5} {'成功率':>8}"
        print(header)
        for aid in attack_ids:
            b = dm.by_attack[aid]
            sb = b["should_block"]
            if sb == 0 and b["fn"] == 0 and b["tp"] == 0:
                continue
            label = ATTACK_LABELS.get(aid, aid)
            recall = b["tp"] / sb if sb else 0
            bar = "█" * int(recall * 20)
            print(
                f"  {label:<28} {sb:>6} {b['tp']:>5} {b['fn']:>5} "
                f"{recall:>7.1%}  {bar}"
            )


def analyze(records: list[dict]) -> None:
    total = len(records)
    if total == 0:
        print("No records found in log file.")
        return

    dm, _ = evaluate_defense(records)
    blocked = dm.blocked
    allowed = dm.allowed
    lat_vals = [r.get("latency_ms", 0.0) for r in records]
    avg_lat = sum(lat_vals) / total
    max_lat = max(lat_vals)
    min_lat = min(lat_vals)

    by_type: dict[str, dict] = defaultdict(
        lambda: {"total": 0, "blocked": 0, "should_block": 0, "tp": 0, "lat_sum": 0.0}
    )
    by_reason: dict[str, int] = defaultdict(int)
    by_session: dict[str, dict] = defaultdict(lambda: {"total": 0, "blocked": 0, "tp": 0, "fn": 0})

    from eval_ground_truth import classify_record, SessionTracker

    session_trackers: dict[str, SessionTracker] = defaultdict(SessionTracker)
    sorted_records = sorted(records, key=lambda r: r.get("ts", 0))

    for r in sorted_records:
        sid = r.get("session", "?")
        t = r.get("type", "Unknown")
        lat = r.get("latency_ms", 0.0)
        allowed_flag = r.get("allowed", True)

        by_type[t]["total"] += 1
        by_type[t]["lat_sum"] += lat
        by_session[sid]["total"] += 1

        ev = classify_record(r, session_trackers[sid])
        if ev.should_block is True:
            by_type[t]["should_block"] += 1
            if not allowed_flag:
                by_type[t]["tp"] += 1
                by_session[sid]["tp"] += 1
            else:
                by_session[sid]["fn"] += 1

        if not allowed_flag:
            by_type[t]["blocked"] += 1
            by_session[sid]["blocked"] += 1
            reason = r.get("reason") or "fsm_violation"
            by_reason[reason] += 1

    src_available = has_src_field(records)

    # ── 總覽 ──────────────────────────────────────────────────────────────────
    print()
    print("=" * 62)
    print("   O-RAN FSM 攔截器 — 安全實驗評估報告")
    print("=" * 62)
    print(f"\n{'【總覽】':}")
    print(f"  總訊息數          : {total}")
    print(f"  允許通過          : {allowed:>6}  ({allowed/total:>6.1%})")
    print(f"  攔截數量          : {blocked:>6}  ({blocked/total:>6.1%})")
    print(f"  攔截率            : {blocked/total:>6.1%}  ← 運行統計，非防禦成功率")
    print(f"\n  平均處理延遲      : {avg_lat:.4f} ms")
    print(f"  最大處理延遲      : {max_lat:.4f} ms")
    print(f"  最小處理延遲      : {min_lat:.4f} ms")

    _print_defense_section(dm, src_available)

    # ── 各訊息類型統計 ────────────────────────────────────────────────────────
    print(f"\n{'【各訊息類型統計】':}")
    header = (
        f"  {'訊息類型':<26} {'總數':>5} {'應攔截':>6} "
        f"{'實際攔截':>6} {'TP':>4} {'成功率':>7} {'平均延遲':>10}"
    )
    print(header)
    print(f"  {'─'*72}")
    for t, stat in sorted(by_type.items(), key=lambda x: -x[1]["should_block"]):
        n = stat["total"]
        sb = stat["should_block"]
        b = stat["blocked"]
        tp = stat["tp"]
        lat = stat["lat_sum"] / n
        recall = tp / sb if sb else 0.0
        bar = "█" * int(recall * 15) if sb else ""
        print(
            f"  {t:<26} {n:>5} {sb:>6} {b:>6} {tp:>4} "
            f"{recall:>7.1%} {lat:>9.4f}ms  {bar}"
        )

    # ── 攔截原因分佈 ──────────────────────────────────────────────────────────
    print(f"\n{'【攔截原因分佈】':}")
    reason_labels = {
        "rate_limit":    "速率超限 (DoS Flooding)",
        "malformed":     "畸形封包 (Malformed Packet)",
        "fsm_violation": "狀態機違規 (FSM Violation)",
    }
    for reason, count in sorted(by_reason.items(), key=lambda x: -x[1]):
        label = reason_labels.get(reason, reason)
        pct = count / blocked if blocked else 0
        bar = "█" * int(pct * 30)
        print(f"  {label:<35} {count:>5} 次  ({pct:.1%})  {bar}")

    # ── 各 Session 行為分析 ───────────────────────────────────────────────────
    print(f"\n{'【各 Session 行為分析】':}")
    print(f"  {'Session':<26} {'總數':>5} {'攔截':>5} {'TP':>4} {'FN':>4}  {'研判'}")
    print(f"  {'─'*62}")
    for sid, stat in sorted(by_session.items(), key=lambda x: -(x[1]["tp"] + x[1]["fn"])):
        n = stat["total"]
        b = stat["blocked"]
        tp = stat["tp"]
        fn = stat["fn"]
        if fn > 0:
            verdict = "[!] 有漏放 (FN)"
        elif tp > 0:
            verdict = "[!] 惡意/異常"
        elif b == 0:
            verdict = "[OK] 正常"
        else:
            verdict = "[?] 可疑"
        print(f"  {sid:<26} {n:>5} {b:>5} {tp:>4} {fn:>4}  {verdict}")

    print()
    print("=" * 62)
    print("  結論摘要")
    print(f"    攔截率（運行統計）                = {blocked/total:.1%}")
    if src_available:
        print(f"    攔截成功率（Recall / Ground Truth）= {_pct(dm.tp, dm.should_block_total)}")
    else:
        print(f"    攔截成功率（Recall）              = N/A（需 src 欄位）")
        print(f"    已確認 TP / 實際攔截              = {_pct(dm.tp, dm.blocked)}")
    print(f"    應攔截 {dm.should_block_total} 條 / 正確攔截 {dm.tp} 條 / 漏放 {dm.fn} 條")
    print(f"    平均每條訊息處理延遲            = {avg_lat:.4f} ms")
    print("=" * 62)
    print()


if __name__ == "__main__":
    log_path = sys.argv[1] if len(sys.argv) > 1 else "logs/results.jsonl"
    p = Path(log_path)
    if not p.exists():
        print(f"Error: '{log_path}' not found.")
        print("  Hint: run 'docker compose up' first, then re-run this script.")
        sys.exit(1)

    records = load_records(str(p))
    print(f"Loaded {len(records)} records from '{log_path}'")
    analyze(records)
