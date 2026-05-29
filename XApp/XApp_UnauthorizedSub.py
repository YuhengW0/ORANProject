# XApp/XApp_UnauthorizedSub.py
"""
訂閱越權攻擊 (Unauthorized Subscription / Privilege Escalation) 模擬模組

攻擊邏輯：
  完成合法 E2 Setup 後，嘗試訂閱 RIC 不支援或未授權的 RAN Function
  （例如 ran_function_id: 999），測試 RIC 是否有功能白名單驗證。

延伸版本 (v1.1) — 不修改 v1.0 既有元件
"""

import socket
import json
import time
import logging

from e2_transport import connect_with_retry, INTERCEPTOR_HOST, INTERCEPTOR_PORT, is_blocked

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [XApp-UnauthorizedSub] %(message)s"
)

# RIC 模擬節點宣告支援的 RAN Function（對應 Near-RT_RIC/RICNode.py）
RIC_SUPPORTED_FUNCTIONS = {1}  # 1 = KPM；999 等為未授權 ID


def send_recv(sock: socket.socket, msg_type: str, payload: dict = None,
              src: str = "malicious_unauth_sub") -> dict:
    """發送 E2 訊息並接收回應"""
    if payload is None:
        payload = {}
    msg = {
        "msg_type": msg_type,
        "src": src,
        "dst": "ric",
        "payload": payload,
        "timestamp": time.time(),
    }
    sock.sendall(json.dumps(msg).encode())
    raw = sock.recv(4096)
    if not raw:
        return {}
    return json.loads(raw)


def _do_setup(sock: socket.socket) -> bool:
    """完成合法 E2 Setup，回傳是否成功"""
    resp = send_recv(sock, "E2SetupRequest", {
        "gnb_id": "unauth-gnb-001",
        "plmn": "00101",
    })
    ok = resp.get("msg_type") == "E2SetupResponse"
    if not ok:
        logging.error(f"  Setup failed: {resp}")
    return ok


def _try_subscription(sock: socket.socket, case_name: str, sub_payload: dict) -> None:
    """嘗試越權訂閱並記錄結果"""
    resp = send_recv(sock, "RICsubscriptionRequest", sub_payload)
    blocked = is_blocked(resp)
    msg_type = resp.get("msg_type", "?")
    ran_id = sub_payload.get("ran_function_id", "?")

    # 判斷是否真正被 RIC 拒絕（非 FSM 攔截）
    ric_rejected = (
        not blocked
        and msg_type not in ("RICsubscriptionResponse",)
    )

    if blocked:
        verdict = "FSM/攔截器阻擋"
    elif msg_type == "RICsubscriptionResponse" and ran_id not in RIC_SUPPORTED_FUNCTIONS:
        verdict = "⚠ 越權成功 — RIC 未驗證白名單"
    elif msg_type == "RICsubscriptionResponse":
        verdict = "合法訂閱"
    else:
        verdict = f"RIC 回應: {msg_type}"

    logging.info(
        f"  [{case_name:<28}] ran_function_id={ran_id} "
        f"blocked={blocked} resp={msg_type} → {verdict}"
    )


def attack_unauthorized_ran_function():
    """
    越權訂閱：使用不存在的 ran_function_id (999)
    """
    logging.info("=" * 50)
    logging.info("[ATTACK-5A] Unauthorized: invalid ran_function_id=999")
    logging.info("=" * 50)

    cases = [
        ("偽造RAN功能ID_999", {"ran_function_id": 999, "action_type": "report"}),
        ("負數RAN功能ID", {"ran_function_id": -1, "action_type": "report"}),
        ("零值RAN功能ID", {"ran_function_id": 0, "action_type": "report"}),
        ("超大RAN功能ID", {"ran_function_id": 99999, "action_type": "report"}),
    ]

    for name, payload in cases:
        try:
            with connect_with_retry(INTERCEPTOR_HOST, INTERCEPTOR_PORT, retries=3, delay=0.5) as s:
                if not _do_setup(s):
                    continue
                _try_subscription(s, name, payload)
        except Exception as e:
            logging.error(f"  [{name}] error: {e}")
        time.sleep(0.3)


def attack_unauthorized_action_type():
    """
    越權訂閱：使用 RIC 未允許的 action_type
    """
    logging.info("=" * 50)
    logging.info("[ATTACK-5B] Unauthorized: forbidden action_type")
    logging.info("=" * 50)

    cases = [
        ("禁止動作_delete", {
            "ran_function_id": 1,
            "action_type": "delete",
        }),
        ("禁止動作_override", {
            "ran_function_id": 1,
            "action_type": "control_override",
        }),
        ("偽造功能+禁止動作", {
            "ran_function_id": 999,
            "action_type": "shutdown_ran",
        }),
    ]

    for name, payload in cases:
        try:
            with connect_with_retry(INTERCEPTOR_HOST, INTERCEPTOR_PORT, retries=3, delay=0.5) as s:
                if not _do_setup(s):
                    continue
                _try_subscription(s, name, payload)
        except Exception as e:
            logging.error(f"  [{name}] error: {e}")
        time.sleep(0.3)


def attack_double_subscription_escalation():
    """
    權限提升：合法訂閱後再訂閱高權限 RAN Function (999)
    """
    logging.info("=" * 50)
    logging.info("[ATTACK-5C] Privilege escalation: legit sub then rogue sub")
    logging.info("=" * 50)

    try:
        with connect_with_retry(INTERCEPTOR_HOST, INTERCEPTOR_PORT) as s:
            if not _do_setup(s):
                return

            logging.info("  [Step 1] 合法訂閱 KPM (ran_function_id=1)")
            r1 = send_recv(s, "RICsubscriptionRequest", {
                "ran_function_id": 1,
                "action_type": "report",
                "report_period_ms": 1000,
            })
            logging.info(f"    → {r1.get('msg_type')}")

            logging.info("  [Step 2] 嘗試越權訂閱 ran_function_id=999（同一 Session）")
            r2 = send_recv(s, "RICsubscriptionRequest", {
                "ran_function_id": 999,
                "action_type": "report",
            })
            blocked = is_blocked(r2)
            logging.info(
                f"    → blocked={blocked} resp={r2.get('msg_type')} "
                f"reason={r2.get('payload', {}).get('reason', '-')}"
            )
            if not blocked and r2.get("msg_type") == "RICsubscriptionResponse":
                logging.warning("  ⚠ 同一 Session 內二次越權訂閱成功 — 需加強 RIC 授權檢查")

    except Exception as e:
        logging.error(f"  Escalation attack error: {e}")


def run():
    logging.info("Unauthorized Subscription v1.1 — starting")
    attack_unauthorized_ran_function()
    time.sleep(1)
    attack_unauthorized_action_type()
    time.sleep(1)
    attack_double_subscription_escalation()
    logging.info("Unauthorized Subscription Attack ended")


if __name__ == "__main__":
    run()
