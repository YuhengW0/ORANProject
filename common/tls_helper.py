# common/tls_helper.py
"""
TLS 雙向認證輔助模組 (mTLS)

模擬 O-RAN 節點間加密通訊需求。
由 ENABLE_TLS 環境變數控制；未啟用時所有函式回傳原始 socket。

延伸版本 (v1.1)
"""

import os
import ssl
import socket
import logging

logger = logging.getLogger(__name__)

CERT_DIR = os.getenv("CERT_DIR", "/app/certs")
ENABLE_TLS = os.getenv("ENABLE_TLS", "").lower() in ("1", "true", "yes")


def is_tls_enabled() -> bool:
    return ENABLE_TLS


def _cert_paths() -> dict:
    return {
        "ca":   os.path.join(CERT_DIR, "ca.crt"),
        "cert": os.path.join(CERT_DIR, "server.crt"),
        "key":  os.path.join(CERT_DIR, "server.key"),
        "client_cert": os.path.join(CERT_DIR, "client.crt"),
        "client_key":  os.path.join(CERT_DIR, "client.key"),
    }


def create_server_ssl_context() -> ssl.SSLContext:
    """建立伺服器端 mTLS context（要求客戶端憑證）"""
    paths = _cert_paths()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(paths["cert"], paths["key"])
    ctx.load_verify_locations(paths["ca"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def create_client_ssl_context() -> ssl.SSLContext:
    """建立客戶端 mTLS context"""
    paths = _cert_paths()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(paths["client_cert"], paths["client_key"])
    ctx.load_verify_locations(paths["ca"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False
    return ctx


def wrap_server_socket(sock: socket.socket) -> ssl.SSLSocket | socket.socket:
    """將監聽後接受的 socket 包裝為 TLS"""
    if not ENABLE_TLS:
        return sock
    ctx = create_server_ssl_context()
    return ctx.wrap_socket(sock, server_side=True)


def wrap_listen_socket(sock: socket.socket) -> socket.socket:
    """將 listen socket 包裝為 TLS（伺服器）"""
    if not ENABLE_TLS:
        return sock
    ctx = create_server_ssl_context()
    return ctx.wrap_socket(sock, server_side=True)


def connect_tls(
    host: str,
    port: int,
    timeout: float = 10.0,
) -> ssl.SSLSocket | socket.socket:
    """建立 TLS 客戶端連線"""
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    if not ENABLE_TLS:
        raw.connect((host, port))
        return raw
    ctx = create_client_ssl_context()
    tls_sock = ctx.wrap_socket(raw, server_hostname=host)
    tls_sock.connect((host, port))
    logger.info(f"TLS connected to {host}:{port}")
    return tls_sock
