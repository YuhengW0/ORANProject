# XApp/e2_transport.py
"""
E2 傳輸層共用模組

統一處理：
  - 連線重試
  - 可選 TLS（ENABLE_TLS=1）
  - 攔截器位址設定

v1.0 行為：ENABLE_TLS 未設定時與原始 socket 行為相同。
"""

import json
import logging
import os
import socket
import sys
import time

# 將 common 模組加入路徑（Docker: /app/common；本機: ../common）
_COMMON = os.path.join(os.path.dirname(__file__), "common")
if not os.path.isdir(_COMMON):
    _COMMON = os.path.join(os.path.dirname(__file__), "..", "common")
if os.path.isdir(_COMMON) and _COMMON not in sys.path:
    sys.path.insert(0, os.path.abspath(_COMMON))

try:
    from tls_helper import connect_tls, is_tls_enabled
except ImportError:
    def is_tls_enabled() -> bool:
        return False

    def connect_tls(host, port, timeout=10.0):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        return s

INTERCEPTOR_HOST = os.getenv("INTERCEPTOR_HOST", "interceptor")
INTERCEPTOR_PORT = int(os.getenv("INTERCEPTOR_PORT", "36422"))


def connect_with_retry(
    host: str = None,
    port: int = None,
    retries: int = 10,
    delay: float = 2.0,
) -> socket.socket:
    """帶重試的連線（支援 TLS）"""
    host = host or INTERCEPTOR_HOST
    port = port or INTERCEPTOR_PORT
    tls_label = "TLS" if is_tls_enabled() else "TCP"

    for attempt in range(1, retries + 1):
        try:
            s = connect_tls(host, port)
            logging.info(f"Connected ({tls_label}) to {host}:{port}")
            return s
        except OSError as e:
            logging.warning(f"Connect retry {attempt}/{retries}: {e}")
            time.sleep(delay)
    raise RuntimeError(f"Could not connect to {host}:{port} after {retries} retries")


def send_recv(sock: socket.socket, msg_type: str, payload: dict = None,
              src: str = "xapp", timestamp: float = None) -> dict:
    """發送 E2 訊息並接收回應"""
    if payload is None:
        payload = {}
    msg = {
        "msg_type": msg_type,
        "src": src,
        "dst": "ric",
        "payload": payload,
        "timestamp": timestamp if timestamp is not None else time.time(),
    }
    sock.sendall(json.dumps(msg).encode())
    raw = sock.recv(65535)
    if not raw:
        return {}
    return json.loads(raw)


def send_recv_raw(sock: socket.socket, msg: dict) -> dict:
    """發送完整訊息 dict"""
    sock.sendall(json.dumps(msg).encode())
    raw = sock.recv(65535)
    if not raw:
        return {}
    return json.loads(raw)


def is_blocked(resp: dict) -> bool:
    return resp.get("msg_type") == "Blocked"
