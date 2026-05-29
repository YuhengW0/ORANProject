# FSM_Interceptor/DefenseExtensions.py
"""
v1.1 延伸防禦模組（第四層及輔助防禦）

整合：
  - ReplayGuard：過期 timestamp / 重複 seq
  - RanFunctionWhitelist：訂閱越權檢查
  - SessionLimiter：慢速 Session 耗盡防護
  - AnomalyDetector：KPI 統計異常偵測

由 ENABLE_V11_DEFENSE 環境變數控制是否啟用。
"""

import logging
import time
import threading
from collections import defaultdict

from AnomalyDetector import AnomalyDetector

# 訊息 timestamp 允許的最大時差（秒）
MAX_MESSAGE_AGE_SEC = 120
MAX_CLOCK_SKEW_SEC = 30

# RIC 授權的 RAN Function 白名單
ALLOWED_RAN_FUNCTION_IDS = {1}
ALLOWED_ACTION_TYPES = {"report", "insert"}

# 同時允許的最大並發 Session 數（防慢速耗盡）
MAX_CONCURRENT_SESSIONS = 40


class ReplayGuard:
    """重播攻擊防護：時間戳新鮮度 + Indication 序號去重"""

    def __init__(self):
        self._seen_seq: dict[str, set] = defaultdict(set)
        self._lock = threading.Lock()

    def cleanup(self, session_id: str) -> None:
        with self._lock:
            self._seen_seq.pop(session_id, None)

    def check_timestamp(self, msg: dict) -> tuple[bool, str]:
        """
        檢查訊息 timestamp 是否過期或異常。

        Returns:
            (should_block, reason)  should_block=True 表示應攔截
        """
        ts = msg.get("timestamp")
        if ts is None:
            return False, ""
        try:
            ts = float(ts)
        except (TypeError, ValueError):
            return True, "replay_invalid_timestamp"

        now = time.time()
        age = now - ts
        if age > MAX_MESSAGE_AGE_SEC:
            logging.warning(f"[REPLAY] stale message age={age:.1f}s")
            return True, "replay_stale_timestamp"
        if age < -MAX_CLOCK_SKEW_SEC:
            logging.warning(f"[REPLAY] future timestamp skew={-age:.1f}s")
            return True, "replay_future_timestamp"
        return False, ""

    def check_duplicate_seq(self, msg: dict, session_id: str) -> tuple[bool, str]:
        """檢查 RICindication 是否重複 seq"""
        if msg.get("msg_type") != "RICindication":
            return False, ""

        payload = msg.get("payload") or {}
        seq = payload.get("seq")
        if seq is None:
            return False, ""

        with self._lock:
            seen = self._seen_seq[session_id]
            if seq in seen:
                logging.warning(f"[REPLAY] duplicate seq={seq} session={session_id}")
                return True, "replay_duplicate_seq"
            seen.add(seq)
        return False, ""


class RanFunctionWhitelist:
    """訂閱越權防護：RAN Function / action_type 白名單"""

    def check_subscription(self, msg: dict) -> tuple[bool, str]:
        if msg.get("msg_type") != "RICsubscriptionRequest":
            return False, ""

        payload = msg.get("payload") or {}
        ran_id = payload.get("ran_function_id")
        action = payload.get("action_type", "")

        try:
            ran_id_int = int(ran_id)
        except (TypeError, ValueError):
            logging.warning(f"[UNAUTH] invalid ran_function_id={ran_id}")
            return True, "unauthorized_ran_function"

        if ran_id_int not in ALLOWED_RAN_FUNCTION_IDS:
            logging.warning(f"[UNAUTH] ran_function_id={ran_id_int} not in whitelist")
            return True, "unauthorized_ran_function"

        if action and action not in ALLOWED_ACTION_TYPES:
            logging.warning(f"[UNAUTH] action_type={action} not allowed")
            return True, "unauthorized_action_type"

        return False, ""


class SessionLimiter:
    """慢速 Session 耗盡防護：限制並發連線數"""

    def __init__(self, max_sessions: int = MAX_CONCURRENT_SESSIONS):
        self._max = max_sessions
        self._active = 0
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        with self._lock:
            if self._active >= self._max:
                logging.warning(
                    f"[SESSION_LIMIT] max concurrent sessions ({self._max}) reached"
                )
                return False
            self._active += 1
            return True

    def release(self) -> None:
        with self._lock:
            self._active = max(0, self._active - 1)

    @property
    def active_count(self) -> int:
        with self._lock:
            return self._active


class DefenseExtensions:
    """
    v1.1 延伸防禦統一入口

    在 FSM 第三層驗證通過後呼叫 check_message()。
    """

    def __init__(self):
        self.replay = ReplayGuard()
        self.whitelist = RanFunctionWhitelist()
        self.sessions = SessionLimiter()
        self.anomaly = AnomalyDetector()

    def try_acquire_session(self) -> bool:
        return self.sessions.try_acquire()

    def release_session(self, session_id: str) -> None:
        self.sessions.release()
        self.replay.cleanup(session_id)
        self.anomaly.cleanup(session_id)

    def check_pre_fsm(self, msg: dict, session_id: str) -> tuple[bool, str]:
        """
        FSM 之前的檢查（避免非法訊息污染狀態機）

        - 時間戳新鮮度
        - 訂閱白名單
        """
        block, reason = self.replay.check_timestamp(msg)
        if block:
            return True, reason

        block, reason = self.whitelist.check_subscription(msg)
        if block:
            return True, reason

        return False, ""

    def check_post_fsm(self, msg: dict, session_id: str) -> tuple[bool, str]:
        """
        FSM 通過後的檢查（需合法狀態後才評估）

        - 重複 seq
        - KPI 異常
        """
        block, reason = self.replay.check_duplicate_seq(msg, session_id)
        if block:
            return True, reason

        if msg.get("msg_type") == "RICindication":
            kpi = (msg.get("payload") or {}).get("kpi_value")
            if kpi is not None:
                block, detail = self.anomaly.check(session_id, kpi)
                if block:
                    return True, f"anomaly_{detail}" if detail else "anomaly_kpi"

        return False, ""
