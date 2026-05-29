# FSM_Interceptor/FSM_Interceptor.py
"""
狀態機攔截器模組
基於有限狀態機 (FSM) 實現 E2 訊息的異常偵測和防禦

防禦層級：
  1. Rate Limiting — 高頻率訊息（DoS 洪水）檢測
  2. JSON Validation — 畸形封包過濾
  3. FSM State Check — 狀態機違規（亂序/未授權訊息）偵測
  4. [v1.1] DefenseExtensions — 重播/白名單/KPI異常/Session上限（ENABLE_V11_DEFENSE=1）
"""

from transitions import Machine
from Metrics import MetricsCollector
from collections import defaultdict
import os
import sys
import socket
import json
import logging
import time
import threading

# v1.1 延伸防禦（環境變數關閉時不載入，保持 v1.0 行為）
ENABLE_V11_DEFENSE = os.getenv("ENABLE_V11_DEFENSE", "").lower() in ("1", "true", "yes")

if ENABLE_V11_DEFENSE:
    from DefenseExtensions import DefenseExtensions

# TLS 支援（common 模組）
_COMMON = os.path.join(os.path.dirname(__file__), "common")
if not os.path.isdir(_COMMON):
    _COMMON = os.path.join(os.path.dirname(__file__), "..", "common")
if os.path.isdir(_COMMON):
    sys.path.insert(0, os.path.abspath(_COMMON))
try:
    from tls_helper import connect_tls, wrap_server_socket, is_tls_enabled
except ImportError:
    def is_tls_enabled() -> bool:
        return False

    def wrap_server_socket(sock):
        return sock

    def connect_tls(host, port, timeout=10.0):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((host, port))
        return s

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [Interceptor] %(levelname)s %(message)s"
)


# ── 速率限制器 ────────────────────────────────────────────────────────────────
class RateLimiter:
    """
    滑動視窗速率限制器

    每個 session 在 1 秒內最多允許 MAX_RATE 條訊息。
    超過閾值的訊息將在 FSM 驗證之前即被攔截，
    防禦高頻率 DoS 洪水攻擊。
    """
    MAX_RATE = 20  # 每秒最大允許訊息數（正常 xApp 約 2/s，DoS 約 50/s）

    def __init__(self):
        self._window: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def is_allowed(self, session_id: str) -> bool:
        """
        檢查 session 的當前速率是否未超過閾值。

        Returns:
            True  → 速率正常，允許繼續
            False → 超過速率上限，應阻止
        """
        now = time.time()
        with self._lock:
            ts = self._window[session_id]
            # 移除 1 秒滑動視窗外的舊時間戳
            self._window[session_id] = [t for t in ts if now - t < 1.0]
            self._window[session_id].append(now)
            return len(self._window[session_id]) <= self.MAX_RATE

    def cleanup(self, session_id: str):
        """Session 結束時清理資源"""
        with self._lock:
            self._window.pop(session_id, None)


# ── E2 會話狀態機 ─────────────────────────────────────────────────────────────
class E2SessionFSM:
    """
    E2 會話狀態機

    合法狀態流轉：IDLE → SETUP → ACTIVE → IDLE

    任何不符合此狀態機的訊息序列（包含亂序、重複 Setup、
    未訂閱就發 Indication 等）均視為異常並加以阻止。
    """
    states = ['IDLE', 'SETUP', 'ACTIVE', 'ERROR']

    # `transitions` 庫在 __init__ 時動態注入此屬性
    state: str = "IDLE"

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.violation_count = 0
        self.machine = Machine(
            model=self,
            states=E2SessionFSM.states,
            initial='IDLE',
            transitions=[
                {'trigger': 'recv_setup_req',  'source': 'IDLE',   'dest': 'SETUP'},
                {'trigger': 'recv_sub_req',    'source': 'SETUP',  'dest': 'ACTIVE'},
                {'trigger': 'recv_indication', 'source': 'ACTIVE', 'dest': 'ACTIVE'},
                {'trigger': 'recv_control',    'source': 'ACTIVE', 'dest': 'ACTIVE'},
                {'trigger': 'recv_reset',      'source': '*',      'dest': 'IDLE'},
                {'trigger': 'flag_error',      'source': '*',      'dest': 'ERROR'},
            ]
        )

    MSG_TRIGGER_MAP = {
        "E2SetupRequest":         "recv_setup_req",
        "RICsubscriptionRequest": "recv_sub_req",
        "RICindication":          "recv_indication",
        "RICcontrolRequest":      "recv_control",
        "ResetRequest":           "recv_reset",
    }

    def validate(self, msg_type: str) -> bool:
        """
        嘗試觸發 FSM 狀態轉換。

        Returns:
            True  → 轉換合法，訊息被接受
            False → 轉換非法（或未知訊息類型），視為違規
        """
        trigger = self.MSG_TRIGGER_MAP.get(msg_type if isinstance(msg_type, str) else "")
        if trigger is None:
            self.violation_count += 1
            return False
        try:
            getattr(self, trigger)()
            return True
        except Exception:
            self.violation_count += 1
            return False


# ── FSM 攔截器主體 ────────────────────────────────────────────────────────────
class FSMInterceptor:
    """
    FSM 攔截器

    架構：xApp → [Interceptor] → RIC

    攔截器作為透明代理，對每條 E2 訊息依序執行：
      1. 速率限制檢查（RateLimiter）
      2. JSON 格式驗證
      3. FSM 狀態合法性驗證
      4. [v1.1] 延伸防禦（Replay / 白名單 / KPI 異常）

    合法訊息轉發至 RIC 並將真實回應代理回 xApp；
    違規訊息直接回傳 Blocked 回應，不觸達 RIC。
    """

    # 預先編碼各類阻止原因的回應，避免每次重新序列化
    BLOCKED_RESPONSES: dict[str, bytes] = {
        "rate_limit": json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": "rate_limit_exceeded"}
        }).encode(),
        "malformed": json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": "malformed_packet"}
        }).encode(),
        "fsm_violation": json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": "fsm_violation"}
        }).encode(),
        "session_limit": json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": "session_limit_exceeded"}
        }).encode(),
        "replay_stale_timestamp": json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": "replay_stale_timestamp"}
        }).encode(),
        "replay_duplicate_seq": json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": "replay_duplicate_seq"}
        }).encode(),
        "unauthorized_ran_function": json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": "unauthorized_ran_function"}
        }).encode(),
        "unauthorized_action_type": json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": "unauthorized_action_type"}
        }).encode(),
        "anomaly_kpi": json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": "anomaly_kpi"}
        }).encode(),
    }

    def __init__(self, listen_port=36422, ric_host="ric", ric_port=36421):
        self.listen_port = listen_port
        self.ric_host = ric_host
        self.ric_port = ric_port
        self.sessions: dict[str, E2SessionFSM] = {}
        self.sessions_lock = threading.Lock()
        self.stats = {"allowed": 0, "blocked": 0}
        self.rate_limiter = RateLimiter()
        self.metrics = MetricsCollector()
        self.v11_enabled = ENABLE_V11_DEFENSE
        self.defense = DefenseExtensions() if self.v11_enabled else None

    def _get_or_create_session(self, session_id: str) -> E2SessionFSM:
        with self.sessions_lock:
            if session_id not in self.sessions:
                self.sessions[session_id] = E2SessionFSM(session_id)
            return self.sessions[session_id]

    def _blocked_response(self, reason: str) -> bytes:
        """取得 Blocked 回應位元組（支援 v1.1 動態 reason）"""
        if reason in self.BLOCKED_RESPONSES:
            return self.BLOCKED_RESPONSES[reason]
        return json.dumps({
            "msg_type": "Blocked",
            "payload": {"reason": reason},
        }).encode()

    @staticmethod
    def _peek_message(raw: bytes) -> tuple[str, str, dict]:
        """最佳努力解析 JSON，供 metrics / Ground Truth 使用"""
        try:
            msg = json.loads(raw)
            msg_type = msg.get("msg_type", "Unknown")
            if not isinstance(msg_type, str):
                msg_type = "MalformedPacket"
            src = msg.get("src", "") or ""
            payload = msg.get("payload") or {}
            return msg_type, src, payload if isinstance(payload, dict) else {}
        except (json.JSONDecodeError, ValueError):
            return "MalformedPacket", "", {}

    @staticmethod
    def _payload_summary(msg_type: str, payload: dict) -> dict:
        """提取 Ground Truth 判定所需的关键负载字段"""
        if not payload:
            return {}
        summary: dict = {}
        for key in ("ran_function_id", "action_type", "seq", "kpi_value", "subscription_id"):
            if key in payload:
                summary[key] = payload[key]
        return summary

    def handle_message(self, raw: bytes, session_id: str) -> tuple[bool, str, str, str, dict]:
        """
        防禦管道：速率限制 → JSON 驗證 → FSM → [v1.1] 延伸檢查

        Returns:
            (allowed, msg_type, block_reason, src, payload_summary)
        """
        peek_type, peek_src, peek_payload = self._peek_message(raw)

        # ── 第一層：速率限制 ────────────────────────────────────────────
        if not self.rate_limiter.is_allowed(session_id):
            logging.warning(f"[RATE_BLOCK] session={session_id} rate exceeded")
            self.stats["blocked"] += 1
            return (
                False, peek_type, "rate_limit", peek_src,
                self._payload_summary(peek_type, peek_payload),
            )

        # ── 第二層：JSON 格式驗證 ────────────────────────────────────────
        try:
            msg = json.loads(raw)
            msg_type = msg.get("msg_type", "Unknown")
            src = msg.get("src", "") or ""
            payload = msg.get("payload") or {}
            if not isinstance(payload, dict):
                payload = {}
            payload_summary = self._payload_summary(msg_type, payload)
            # msg_type 必須是字串，否則視為畸形
            if not isinstance(msg_type, str):
                raise ValueError(f"msg_type must be str, got {type(msg_type).__name__}")
        except (json.JSONDecodeError, ValueError) as e:
            logging.warning(f"[MALFORMED_BLOCK] session={session_id} reason={e}")
            self.stats["blocked"] += 1
            return False, peek_type or "MalformedPacket", "malformed", peek_src, {}

        # ── v1.1 前置檢查（時間戳 / 訂閱白名單，在 FSM 之前）──────────────
        if self.v11_enabled and self.defense:
            block, v11_reason = self.defense.check_pre_fsm(msg, session_id)
            if block:
                logging.warning(
                    f"[V11_PRE_BLOCK] session={session_id} type={msg_type} reason={v11_reason}"
                )
                self.stats["blocked"] += 1
                return False, msg_type, v11_reason, src, payload_summary

        # ── 第三層：FSM 狀態機驗證 ───────────────────────────────────────
        fsm = self._get_or_create_session(session_id)
        allowed = fsm.validate(msg_type)
        status = "ALLOW" if allowed else "FSM_BLOCK"
        logging.info(
            f"[{status}] session={session_id} "
            f"type={msg_type} state={fsm.state} violations={fsm.violation_count}"
        )

        if not allowed:
            self.stats["blocked"] += 1
            return False, msg_type, "fsm_violation", src, payload_summary

        # ── 第四層：v1.1 後置檢查（重複 seq / KPI 異常）────────────────────
        if self.v11_enabled and self.defense:
            block, v11_reason = self.defense.check_post_fsm(msg, session_id)
            if block:
                logging.warning(
                    f"[V11_POST_BLOCK] session={session_id} type={msg_type} reason={v11_reason}"
                )
                self.stats["blocked"] += 1
                metric_reason = "anomaly_kpi" if v11_reason.startswith("anomaly_") else v11_reason
                return False, msg_type, metric_reason, src, payload_summary

        self.stats["allowed"] += 1
        return True, msg_type, "", src, payload_summary

    def start(self):
        """啟動攔截器，監聽 xApp 連接"""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", self.listen_port))
            srv.listen(50)
            tls_mode = "TLS+mTLS" if is_tls_enabled() else "plain TCP"
            v11_mode = "ON" if self.v11_enabled else "OFF"
            logging.info(
                f"FSM Interceptor listening on :{self.listen_port} "
                f"(rate_limit={RateLimiter.MAX_RATE}/s, transport={tls_mode}, v1.1={v11_mode})"
            )
            while True:
                conn, addr = srv.accept()
                session_id = f"{addr[0]}:{addr[1]}"

                # v1.1：Session 並發上限（慢速耗盡防護）
                if self.v11_enabled and self.defense:
                    if not self.defense.try_acquire_session():
                        logging.warning(f"[SESSION_LIMIT] reject {session_id}")
                        self.stats["blocked"] += 1
                        self.metrics.record(
                            session_id, "SessionLimit", False, 0.0, "session_limit"
                        )
                        try:
                            conn.sendall(self._blocked_response("session_limit"))
                        except OSError:
                            pass
                        conn.close()
                        continue

                if is_tls_enabled():
                    try:
                        conn = wrap_server_socket(conn)
                    except Exception as e:
                        logging.error(f"TLS handshake failed for {session_id}: {e}")
                        conn.close()
                        if self.v11_enabled and self.defense:
                            self.defense.release_session(session_id)
                        continue

                t = threading.Thread(
                    target=self._handle_conn,
                    args=(conn, session_id),
                    daemon=True
                )
                t.start()

    def _handle_conn(self, conn: socket.socket, session_id: str):
        """處理單個連接的完整生命週期"""
        logging.info(f"New session: {session_id}")

        try:
            ric_sock = connect_tls(self.ric_host, self.ric_port)
        except OSError as e:
            logging.error(f"Cannot reach RIC for {session_id}: {e}")
            conn.close()
            if self.v11_enabled and self.defense:
                self.defense.release_session(session_id)
            return

        with conn, ric_sock:
            while True:
                try:
                    data = conn.recv(65535)
                    if not data:
                        break

                    t0 = time.time()
                    allowed, msg_type, reason, src, payload_summary = self.handle_message(
                        data, session_id
                    )
                    latency_ms = (time.time() - t0) * 1000
                    self.metrics.record(
                        session_id, msg_type, allowed, latency_ms, reason,
                        src=src, payload=payload_summary,
                    )

                    if allowed:
                        ric_sock.sendall(data)
                        ric_resp = ric_sock.recv(65535)
                        conn.sendall(ric_resp)
                    else:
                        conn.sendall(self._blocked_response(reason))

                except (ConnectionResetError, BrokenPipeError):
                    break
                except Exception as e:
                    logging.error(f"Error in session {session_id}: {e}")
                    break

        logging.info(f"Session ended: {session_id}")
        self.rate_limiter.cleanup(session_id)
        if self.v11_enabled and self.defense:
            self.defense.release_session(session_id)
        self.metrics.report()


if __name__ == "__main__":
    interceptor = FSMInterceptor()
    interceptor.start()
