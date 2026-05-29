# XApp/XApp_AnomalyKpi.py
"""
KPI 異常攻擊（配合第四層 AnomalyDetector 測試）

與 v1.0 DoS 不同：先完成合法 Setup + Subscription，
再連續發送固定 kpi_value=99.9，觸發統計異常偵測。

延伸版本 (v1.1) — 獨立腳本，不修改 XApp_Malicious.py
"""

import logging
import time

from e2_transport import connect_with_retry, send_recv, is_blocked

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [XApp-AnomalyKpi] %(message)s"
)

# 連續固定 KPI 筆數（>=3 觸發常數序列偵測）
CONSTANT_KPI_COUNT = 8
CONSTANT_KPI_VALUE = 99.9


def attack_constant_kpi_after_setup():
    """
    合法會話後注入常數異常 KPI

    預期：前幾筆可能通過，累積後被 anomaly_kpi 攔截
    """
    logging.info("=" * 50)
    logging.info("[ATTACK-6] Constant KPI (99.9) after valid Setup")
    logging.info("=" * 50)

    blocked_count = 0
    with connect_with_retry() as s:
        resp = send_recv(s, "E2SetupRequest", {
            "gnb_id": "anomaly-gnb-001",
            "plmn": "00101",
        }, src="malicious_anomaly_kpi")
        if resp.get("msg_type") != "E2SetupResponse":
            logging.error(f"Setup failed: {resp}")
            return

        resp = send_recv(s, "RICsubscriptionRequest", {
            "ran_function_id": 1,
            "action_type": "report",
        }, src="malicious_anomaly_kpi")
        if resp.get("msg_type") != "RICsubscriptionResponse":
            logging.error(f"Subscription failed: {resp}")
            return

        sub_id = resp.get("payload", {}).get("subscription_id", "sub-unknown")
        logging.info(f"  Subscription OK: {sub_id}")

        for i in range(CONSTANT_KPI_COUNT):
            resp = send_recv(s, "RICindication", {
                "subscription_id": sub_id,
                "kpi_value": CONSTANT_KPI_VALUE,
                "seq": i,
            }, src="malicious_anomaly_kpi")
            blocked = is_blocked(resp)
            if blocked:
                blocked_count += 1
            reason = resp.get("payload", {}).get("reason", "-")
            logging.info(
                f"  [{i:02d}] kpi={CONSTANT_KPI_VALUE} blocked={blocked} "
                f"reason={reason} resp={resp.get('msg_type')}"
            )
            time.sleep(0.05)

    logging.info(
        f"[ATTACK-6] done — blocked {blocked_count}/{CONSTANT_KPI_COUNT} "
        f"(expect anomaly_kpi after warmup)"
    )


def run():
    logging.info("Anomaly KPI Attack v1.1 — starting")
    attack_constant_kpi_after_setup()
    logging.info("Anomaly KPI Attack ended")


if __name__ == "__main__":
    run()
