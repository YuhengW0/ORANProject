#!/usr/bin/env python3
"""
O-RAN FSM 拦截器 — Ground Truth 评估模块

区分概念：
  - 拦截率 (Block Rate)       = 实际拦截数 / 总讯息数（运行统计）
  - 拦截成功率 (Recall)       = TP / (TP + FN) = 应拦截恶意讯息中被正确拦截的比例
  - 精确率 (Precision)        = TP / (TP + FP)
  - 误拦率 (False Block Rate) = FP / (FP + TN)
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field


# ── 攻击类别标签 ──────────────────────────────────────────────────────────────
ATTACK_LABELS: dict[str, str] = {
    "ATTACK-1": "DoS 洪水 (ATTACK-1)",
    "ATTACK-2": "畸形封包 (ATTACK-2)",
    "ATTACK-3": "重播攻击 (ATTACK-3)",
    "ATTACK-4": "慢速 Session 耗尽 (ATTACK-4)",
    "ATTACK-5": "订阅越权 (ATTACK-5)",
    "ATTACK-6": "KPI 异常 (ATTACK-6)",
    "BENIGN":   "正常流量 (Benign)",
    "UNKNOWN":  "无法判定 (Unknown)",
}

BENIGN_SRC = frozenset({"xapp_normal", "replay_probe", "post_exhaust_probe"})
MALICIOUS_SRC_PREFIXES = ("malicious_", "attacker", "slow_exhaust_")
FORBIDDEN_ACTION_TYPES = frozenset({"delete", "control_override", "shutdown_ran"})
ANOMALY_KPI_WARMUP = 3  # AnomalyDetector 常数序列阈值


@dataclass
class RecordEval:
    """单条记录的 Ground Truth 评估结果"""
    should_block: bool | None
    attack_id: str
    note: str = ""


@dataclass
class DefenseMetrics:
    """防御效果汇总指标"""
    total: int = 0
    blocked: int = 0
    allowed: int = 0
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0
    unknown: int = 0
    by_attack: dict[str, dict] = field(default_factory=dict)

    @property
    def should_block_total(self) -> int:
        return self.tp + self.fn

    @property
    def block_rate(self) -> float:
        return self.blocked / self.total if self.total else 0.0

    @property
    def recall(self) -> float:
        """拦截成功率 = Recall"""
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def false_block_rate(self) -> float:
        denom = self.fp + self.tn
        return self.fp / denom if denom else 0.0

    @property
    def accuracy(self) -> float:
        known = self.tp + self.fn + self.fp + self.tn
        return (self.tp + self.tn) / known if known else 0.0


class SessionTracker:
    """按 session 追踪协议状态，用于判定 replay / anomaly 等上下文相关攻击"""

    def __init__(self) -> None:
        self.setup_done = False
        self.sub_done = False
        self.ind_count = 0
        self.anomaly_kpi_count = 0
        self.dup_seq_seen: set = set()


def _attack_bucket() -> dict:
    return {"should_block": 0, "blocked": 0, "tp": 0, "fn": 0, "fp": 0}


def _src_attack_id(src: str) -> str:
    if src == "xapp_normal":
        return "BENIGN"
    if src in ("replay_probe", "post_exhaust_probe"):
        return "BENIGN"
    if src == "malicious_xapp":
        return "ATTACK-1"
    if src == "attacker":
        return "ATTACK-2"
    if src == "malicious_replay":
        return "ATTACK-3"
    if src.startswith("slow_exhaust_"):
        return "ATTACK-4"
    if src == "malicious_unauth_sub":
        return "ATTACK-5"
    if src == "malicious_anomaly_kpi":
        return "ATTACK-6"
    return "UNKNOWN"


def _is_unauthorized_subscription(payload: dict) -> bool:
    ran_id = payload.get("ran_function_id")
    action = payload.get("action_type", "")
    try:
        ran_id_int = int(ran_id)
    except (TypeError, ValueError):
        return True
    if ran_id_int not in {1}:
        return True
    if action and action not in {"report", "insert"}:
        return True
    if action in FORBIDDEN_ACTION_TYPES:
        return True
    return False


def classify_record(record: dict, tracker: SessionTracker) -> RecordEval:
    """
    判定单条记录是否「应被拦截」。

    优先使用 record['src']；若无 src 则使用 reason/type 启发式（精度较低）。
    """
    src = record.get("src", "") or ""
    msg_type = record.get("type", "Unknown")
    reason = record.get("reason") or ""
    payload = record.get("payload") or {}
    allowed = record.get("allowed", True)

    # ── 有 src：精确分类 ─────────────────────────────────────────────────────
    if src:
        attack_id = _src_attack_id(src)

        if src in BENIGN_SRC:
            return RecordEval(False, "BENIGN", "正常 xApp / 探测流量")

        if src == "malicious_xapp":
            if msg_type == "RICindication":
                return RecordEval(True, "ATTACK-1", "DoS：未 Setup 直接 Indication")
            return RecordEval(None, "ATTACK-1", "malicious_xapp 非 Indication")

        if src == "attacker":
            if msg_type in ("MalformedPacket", "Unknown") or reason == "malformed":
                return RecordEval(True, "ATTACK-2", "畸形封包")
            if msg_type == "E2SetupRequest" and tracker.setup_done:
                return RecordEval(True, "ATTACK-2", "重复 E2SetupRequest")
            if msg_type == "E2SetupRequest":
                tracker.setup_done = True
                return RecordEval(False, "ATTACK-2", "畸形测试中的合法 Setup")
            if msg_type == "RICindication":
                return RecordEval(True, "ATTACK-2", "超大 Payload Indication")
            return RecordEval(True, "ATTACK-2", "attacker 来源讯息")

        if src.startswith("slow_exhaust_"):
            if msg_type == "SessionLimit" or reason == "session_limit":
                return RecordEval(True, "ATTACK-4", "超出 Session 上限")
            if msg_type == "E2SetupRequest":
                return RecordEval(False, "ATTACK-4", "慢速耗尽：半开 Setup（资源占用）")
            return RecordEval(None, "ATTACK-4")

        if src == "malicious_unauth_sub":
            if msg_type == "E2SetupRequest":
                tracker.setup_done = True
                return RecordEval(False, "ATTACK-5", "越权攻击前的合法 Setup")
            if msg_type == "RICsubscriptionRequest":
                if _is_unauthorized_subscription(payload):
                    return RecordEval(True, "ATTACK-5", "越权订阅")
                tracker.sub_done = True
                return RecordEval(False, "ATTACK-5", "合法订阅（权限提升场景第一步）")
            return RecordEval(None, "ATTACK-5")

        if src == "malicious_replay":
            if msg_type == "E2SetupRequest":
                if reason == "replay_stale_timestamp" or not allowed:
                    return RecordEval(True, "ATTACK-3", "重播过期 Setup")
                tracker.setup_done = True
                return RecordEval(False, "ATTACK-3", "重播攻击中的合法 Setup")
            if msg_type == "RICsubscriptionRequest":
                tracker.sub_done = True
                return RecordEval(False, "ATTACK-3", "重播攻击中的合法 Subscription")
            if msg_type == "RICindication":
                seq = payload.get("seq")
                if not tracker.setup_done and not tracker.sub_done:
                    return RecordEval(True, "ATTACK-3", "孤儿 Indication（无 Setup）")
                if reason in ("replay_stale_timestamp", "replay_duplicate_seq"):
                    return RecordEval(True, "ATTACK-3", f"重播 Indication ({reason})")
                if seq is not None:
                    if seq in tracker.dup_seq_seen:
                        return RecordEval(True, "ATTACK-3", "重复 seq 重播")
                    tracker.dup_seq_seen.add(seq)
                    tracker.ind_count += 1
                    return RecordEval(False, "ATTACK-3", "重播场景首次 Indication")
                tracker.ind_count += 1
                if tracker.ind_count > 1 and reason == "replay_stale_timestamp":
                    return RecordEval(True, "ATTACK-3", "过期 timestamp Indication")
                return RecordEval(None, "ATTACK-3")
            return RecordEval(None, "ATTACK-3")

        if src == "malicious_anomaly_kpi":
            if msg_type in ("E2SetupRequest", "RICsubscriptionRequest"):
                if msg_type == "E2SetupRequest":
                    tracker.setup_done = True
                else:
                    tracker.sub_done = True
                return RecordEval(False, "ATTACK-6", "异常 KPI 攻击前的合法握手")
            if msg_type == "RICindication":
                kpi = payload.get("kpi_value")
                tracker.anomaly_kpi_count += 1
                try:
                    kpi_f = float(kpi)
                except (TypeError, ValueError):
                    return RecordEval(None, "ATTACK-6")
                if kpi_f >= 99.0 and tracker.anomaly_kpi_count >= ANOMALY_KPI_WARMUP:
                    return RecordEval(True, "ATTACK-6", "常数异常 KPI（>=3 笔后应拦截）")
                return RecordEval(False, "ATTACK-6", "KPI 暖机期（允许通过）")
            return RecordEval(None, "ATTACK-6")

    # ── 无 src：启发式（兼容旧日志，精度有限）────────────────────────────────
    if msg_type == "SessionLimit" or reason == "session_limit":
        return RecordEval(True, "ATTACK-4", "启发式：Session 上限")

    if msg_type == "MalformedPacket" or reason == "malformed":
        return RecordEval(True, "ATTACK-2", "启发式：畸形封包")

    if reason == "rate_limit":
        return RecordEval(True, "ATTACK-1", "启发式：速率超限")

    if reason == "fsm_violation":
        return RecordEval(True, "ATTACK-1", "启发式：FSM 违规")

    v11_reasons = {
        "replay_stale_timestamp", "replay_duplicate_seq", "replay_future_timestamp",
        "unauthorized_ran_function", "unauthorized_action_type", "anomaly_kpi",
    }
    if reason in v11_reasons:
        attack_map = {
            "replay_stale_timestamp": "ATTACK-3",
            "replay_duplicate_seq": "ATTACK-3",
            "replay_future_timestamp": "ATTACK-3",
            "unauthorized_ran_function": "ATTACK-5",
            "unauthorized_action_type": "ATTACK-5",
            "anomaly_kpi": "ATTACK-6",
        }
        return RecordEval(True, attack_map.get(reason, "UNKNOWN"), f"启发式：{reason}")

    if not allowed:
        return RecordEval(True, "UNKNOWN", f"启发式：已拦截 ({reason})")

    if msg_type in ("E2SetupRequest", "RICsubscriptionRequest", "RICindication",
                    "RICcontrolRequest", "ResetRequest"):
        return RecordEval(False, "BENIGN", "启发式：合法协议讯息（假定正常）")

    return RecordEval(None, "UNKNOWN", "缺少 src，无法判定")


def evaluate_defense(records: list[dict]) -> tuple[DefenseMetrics, list[RecordEval]]:
    """对全部记录做 Ground Truth 评估，返回汇总指标与逐条结果"""
    metrics = DefenseMetrics()
    evals: list[RecordEval] = []
    session_trackers: dict[str, SessionTracker] = defaultdict(SessionTracker)
    src_available = has_src_field(records)

    sorted_records = sorted(records, key=lambda r: r.get("ts", 0))

    for record in sorted_records:
        sid = record.get("session", "?")
        tracker = session_trackers[sid]
        ev = classify_record(record, tracker)
        evals.append(ev)

        allowed = record.get("allowed", True)
        blocked = not allowed

        metrics.total += 1
        if blocked:
            metrics.blocked += 1
        else:
            metrics.allowed += 1

        attack_id = ev.attack_id
        if attack_id not in metrics.by_attack:
            metrics.by_attack[attack_id] = _attack_bucket()

        bucket = metrics.by_attack[attack_id]

        if ev.should_block is None:
            metrics.unknown += 1
            continue

        if ev.should_block:
            bucket["should_block"] += 1
            if blocked:
                metrics.tp += 1
                bucket["tp"] += 1
                bucket["blocked"] += 1
            else:
                metrics.fn += 1
                bucket["fn"] += 1
        else:
            # 旧日志无 src 时，无法确认放行流量是否 benign，不计入 TN/FP
            if not src_available:
                continue
            if blocked:
                metrics.fp += 1
                bucket["fp"] += 1
                bucket["blocked"] += 1
            else:
                metrics.tn += 1

    return metrics, evals


def has_src_field(records: list[dict]) -> bool:
    return any(r.get("src") for r in records)
