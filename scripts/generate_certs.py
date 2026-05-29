#!/usr/bin/env python3
# scripts/generate_certs.py
"""
產生 O-RAN 模擬環境用的自簽章 mTLS 憑證

輸出目錄：certs/
  - ca.crt / ca.key
  - server.crt / server.key
  - client.crt / client.key

需系統已安裝 OpenSSL；Windows 會自動使用本目錄 openssl.cnf。
"""

import os
import subprocess
import sys
from pathlib import Path

CERT_DIR = Path(__file__).resolve().parent.parent / "certs"
OPENSSL_CNF = Path(__file__).resolve().parent / "openssl.cnf"
DAYS = 365


def openssl_env() -> dict:
    """設定 OPENSSL_CONF，修復 Windows 缺少預設 cnf 的問題"""
    env = os.environ.copy()
    env["OPENSSL_CONF"] = str(OPENSSL_CNF)
    return env


def run(cmd: list[str]) -> None:
    print(">", " ".join(cmd))
    subprocess.run(cmd, check=True, env=openssl_env())


def main() -> None:
    if not OPENSSL_CNF.exists():
        print(f"錯誤：找不到 {OPENSSL_CNF}", file=sys.stderr)
        sys.exit(1)

    CERT_DIR.mkdir(parents=True, exist_ok=True)
    ca_key = CERT_DIR / "ca.key"
    ca_crt = CERT_DIR / "ca.crt"

    if ca_crt.exists():
        print(f"憑證已存在於 {CERT_DIR}")
        print("若要重新產生，請先刪除 certs 目錄內 *.crt *.key 後再執行。")
        return

    run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", str(ca_key), "-out", str(ca_crt),
        "-days", str(DAYS), "-nodes",
        "-subj", "/CN=ORAN-Sim-CA",
    ])

    server_key = CERT_DIR / "server.key"
    server_csr = CERT_DIR / "server.csr"
    server_crt = CERT_DIR / "server.crt"
    run([
        "openssl", "req", "-newkey", "rsa:2048",
        "-keyout", str(server_key), "-out", str(server_csr),
        "-nodes", "-subj", "/CN=oran-interceptor-ric",
    ])
    run([
        "openssl", "x509", "-req", "-in", str(server_csr),
        "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(server_crt), "-days", str(DAYS),
    ])

    client_key = CERT_DIR / "client.key"
    client_csr = CERT_DIR / "client.csr"
    client_crt = CERT_DIR / "client.crt"
    run([
        "openssl", "req", "-newkey", "rsa:2048",
        "-keyout", str(client_key), "-out", str(client_csr),
        "-nodes", "-subj", "/CN=oran-xapp-client",
    ])
    run([
        "openssl", "x509", "-req", "-in", str(client_csr),
        "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(client_crt), "-days", str(DAYS),
    ])

    for f in ("server.csr", "client.csr", "ca.srl"):
        p = CERT_DIR / f
        if p.exists():
            p.unlink()

    print(f"\n完成。憑證目錄：{CERT_DIR}")
    print("TLS 測試：")
    print("  $env:ENABLE_TLS = \"1\"")
    print("  docker compose up -d --force-recreate ric interceptor")
    print("  docker compose run --rm xapp_normal")


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError:
        print("錯誤：找不到 openssl。請安裝 Git for Windows 或 OpenSSL 並加入 PATH。", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"OpenSSL 執行失敗：{e}", file=sys.stderr)
        sys.exit(1)
