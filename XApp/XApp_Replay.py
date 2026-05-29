# XApp/XApp_Replay.py
"""
重播攻擊 (Replay Attack) 模擬模組

攻擊邏輯：
  1. 先完成一次合法 E2 會話，擷取 E2SetupRequest / RICindication 封包內容
  2. 延遲後以「過期 timestamp」或「重複 seq」重新送出
  3. 測試 FSM 攔截器是否能偵測過期時間戳或重複序號

延伸版本 (v1.1) — 不修改 v1.0 既有 XApp_Malicious.py
"""

import socket
import json
import time
import logging

from e2_transport import connect_with_retry, INTERCEPTOR_HOST, INTERCEPTOR_PORT, is_blocked

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [XApp-Replay] %(message)s"
)

# 判定封包是否過期的閾值（秒），供實驗觀察用
REPLAY_STALE_SECONDS = 120
REPLAY_DELAY_SECONDS = 3


def send_recv(sock: socket.socket, msg: dict) -> dict:
    """發送完整 E2 訊息 dict 並接收回應"""
    sock.sendall(json.dumps(msg).encode())
    raw = sock.recv(4096)
    if not raw:
        return {}
    return json.loads(raw)


def send_recv_typed(sock: socket.socket, msg_type: str, payload: dict = None,
                    src: str = "malicious_replay", timestamp: float = None) -> dict:
    """依訊息類型組裝並發送 E2 訊息"""
    if payload is None:
        payload = {}
    msg = {
        "msg_type": msg_type,
        "src": src,
        "dst": "ric",
        "payload": payload,
        "timestamp": timestamp if timestamp is not None else time.time(),
    }
    return send_recv(sock, msg)


def capture_legitimate_session() -> dict:
    """
    執行一次合法會話並擷取可重播的封包範本

    Returns:
        含 setup_msg、indication_msgs、subscription_id 的字典
    """
    logging.info("[Phase 1] 擷取合法 E2 封包 ...")
    captured = {"setup_msg": None, "indication_msgs": [], "subscription_id": None}

    with connect_with_retry(INTERCEPTOR_HOST, INTERCEPTOR_PORT) as s:
        setup_msg = {
            "msg_type": "E2SetupRequest",
            "src": "replay_probe",
            "dst": "ric",
            "payload": {"gnb_id": "gnb-replay-001", "plmn": "00101"},
            "timestamp": time.time(),
        }
        resp = send_recv(s, setup_msg)
        if resp.get("msg_type") != "E2SetupResponse":
            logging.error(f"Setup failed: {resp}")
            return captured
        captured["setup_msg"] = setup_msg

        sub_resp = send_recv_typed(s, "RICsubscriptionRequest", {
            "ran_function_id": 1,
            "action_type": "report",
            "report_period_ms": 1000,
        }, src="replay_probe")
        if sub_resp.get("msg_type") != "RICsubscriptionResponse":
            logging.error(f"Subscription failed: {sub_resp}")
            return captured

        sub_id = sub_resp.get("payload", {}).get("subscription_id", "sub-unknown")
        captured["subscription_id"] = sub_id

        for seq in range(3):
            ind_msg = {
                "msg_type": "RICindication",
                "src": "replay_probe",
                "dst": "ric",
                "payload": {
                    "subscription_id": sub_id,
                    "indication_type": "report",
                    "kpi_value": 72.5,
                    "seq": seq,
                },
                "timestamp": time.time(),
            }
            send_recv(s, ind_msg)
            captured["indication_msgs"].append(ind_msg)
            time.sleep(0.1)

    logging.info(
        f"[Phase 1] 擷取完成 — Setup x1, Indication x{len(captured['indication_msgs'])}"
    )
    return captured


def attack_replay_stale_setup(captured: dict):
    """
    重播攻擊 A：以過期 timestamp 重送 E2SetupRequest

    預期：若防禦層有時間戳檢查應攔截；目前 v1.0 FSM 可能仍放行（實驗觀察用）
    """
    logging.info("=" * 50)
    logging.info("[ATTACK-3A] Replay: stale E2SetupRequest (expired timestamp)")
    logging.info("=" * 50)

    if not captured.get("setup_msg"):
        logging.error("  無可重播的 Setup 封包，跳過")
        return

    stale_ts = time.time() - REPLAY_STALE_SECONDS
    replay_msg = dict(captured["setup_msg"])
    replay_msg["timestamp"] = stale_ts
    replay_msg["src"] = "malicious_replay"

    with connect_with_retry(INTERCEPTOR_HOST, INTERCEPTOR_PORT) as s:
        resp = send_recv(s, replay_msg)
        blocked = is_blocked(resp)
        logging.info(
            f"  stale_ts_age={REPLAY_STALE_SECONDS}s "
            f"blocked={blocked} "
            f"reason={resp.get('payload', {}).get('reason', '-')} "
            f"resp={resp.get('msg_type')}"
        )


def attack_replay_stale_indication(captured: dict):
    """
    重播攻擊 B：在合法 Setup 後重送帶過期 timestamp 的 RICindication
    """
    logging.info("=" * 50)
    logging.info("[ATTACK-3B] Replay: stale RICindication after valid Setup")
    logging.info("=" * 50)

    indications = captured.get("indication_msgs") or []
    if not indications:
        logging.error("  無可重播的 Indication 封包，跳過")
        return

    stale_ind = dict(indications[0])
    stale_ind["timestamp"] = time.time() - REPLAY_STALE_SECONDS
    stale_ind["src"] = "malicious_replay"

    with connect_with_retry(INTERCEPTOR_HOST, INTERCEPTOR_PORT) as s:
        # 先完成合法 Setup + Subscription
        resp = send_recv_typed(s, "E2SetupRequest", {"gnb_id": "gnb-replay-002"})
        if is_blocked(resp):
            logging.info(f"  Setup blocked: {resp}")
            return
        resp = send_recv_typed(s, "RICsubscriptionRequest", {
            "ran_function_id": 1,
            "action_type": "report",
        })
        if is_blocked(resp):
            logging.info(f"  Subscription blocked: {resp}")
            return

        resp = send_recv(s, stale_ind)
        blocked = is_blocked(resp)
        logging.info(
            f"  stale_indication blocked={blocked} "
            f"reason={resp.get('payload', {}).get('reason', '-')} "
            f"resp={resp.get('msg_type')}"
        )


def attack_replay_duplicate_seq(captured: dict):
    """
    重播攻擊 C：重複送出相同 seq 的 RICindication

    預期：若有序號去重機制應攔截第二次；否則可能雙重計入 KPI
    """
    logging.info("=" * 50)
    logging.info("[ATTACK-3C] Replay: duplicate RICindication seq")
    logging.info("=" * 50)

    indications = captured.get("indication_msgs") or []
    if not indications:
        logging.error("  無可重播的 Indication 封包，跳過")
        return

    original = indications[0]
    dup_msg = dict(original)
    dup_msg["src"] = "malicious_replay"
    dup_msg["timestamp"] = time.time()

    with connect_with_retry(INTERCEPTOR_HOST, INTERCEPTOR_PORT) as s:
        resp = send_recv_typed(s, "E2SetupRequest", {"gnb_id": "gnb-replay-003"})
        if is_blocked(resp):
            logging.info(f"  Setup blocked: {resp}")
            return

        sub_id = captured.get("subscription_id", "sub-unknown")
        resp = send_recv_typed(s, "RICsubscriptionRequest", {
            "ran_function_id": 1,
            "action_type": "report",
        })
        if is_blocked(resp):
            logging.info(f"  Subscription blocked: {resp}")
            return
        sub_id = resp.get("payload", {}).get("subscription_id", sub_id)

        # 第一次：合法 seq=0
        first = {
            "msg_type": "RICindication",
            "src": "malicious_replay",
            "dst": "ric",
            "payload": {
                "subscription_id": sub_id,
                "kpi_value": 55.0,
                "seq": dup_msg["payload"].get("seq", 0),
            },
            "timestamp": time.time(),
        }
        r1 = send_recv(s, first)
        logging.info(f"  [1st] seq={first['payload']['seq']} resp={r1.get('msg_type')}")

        # 第二次：重複相同 seq（重播）
        r2 = send_recv(s, dup_msg)
        blocked = is_blocked(r2)
        logging.info(
            f"  [2nd REPLAY] seq={dup_msg['payload'].get('seq')} "
            f"blocked={blocked} reason={r2.get('payload', {}).get('reason', '-')}"
        )


def attack_replay_orphan_indication(captured: dict):
    """
    重播攻擊 D：不經 Setup 直接重送先前擷取的 RICindication（跨連線重播）
    """
    logging.info("=" * 50)
    logging.info("[ATTACK-3D] Replay: orphan RICindication (no Setup, new connection)")
    logging.info("=" * 50)

    indications = captured.get("indication_msgs") or []
    if not indications:
        return

    orphan = dict(indications[0])
    orphan["src"] = "malicious_replay"
    orphan["timestamp"] = time.time()

    with connect_with_retry(INTERCEPTOR_HOST, INTERCEPTOR_PORT) as s:
        resp = send_recv(s, orphan)
        blocked = is_blocked(resp)
        logging.info(
            f"  orphan_indication blocked={blocked} "
            f"reason={resp.get('payload', {}).get('reason', '-')} "
            f"resp={resp.get('msg_type')}"
        )


def run():
    logging.info("Replay Attack v1.1 — starting")
    captured = capture_legitimate_session()

    logging.info(f"[Phase 2] 等待 {REPLAY_DELAY_SECONDS}s 後開始重播 ...")
    time.sleep(REPLAY_DELAY_SECONDS)

    attack_replay_stale_setup(captured)
    time.sleep(1)
    attack_replay_stale_indication(captured)
    time.sleep(1)
    attack_replay_duplicate_seq(captured)
    time.sleep(1)
    attack_replay_orphan_indication(captured)

    logging.info("Replay Attack ended")


if __name__ == "__main__":
    run()
