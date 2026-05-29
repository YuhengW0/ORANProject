# FSM_Interceptor/AnomalyDetector.py
"""
第四層防禦：KPI 異常偵測 (ML / 統計方法)

分析 RICindication 中的 kpi_value 序列，使用：
  - Z-score 偵測突發離群值
  - 常數序列偵測（惡意 xApp 固定送 99.9 等異常模式）

延伸版本 (v1.1) — 由 ENABLE_V11_DEFENSE 環境變數啟用
"""

from collections import defaultdict, deque
import logging
import math
import threading

# 正常 xApp 模擬的 KPI 合理區間（對應 XApp_Normal.py）
KPI_NORMAL_LOW = 35.0
KPI_NORMAL_HIGH = 98.0

# Z-score 閾值（超過視為異常）
ZSCORE_THRESHOLD = 3.0

# 至少需要多少筆樣本才啟用 Z-score
MIN_SAMPLES_ZSCORE = 5

# 滑動視窗大小
WINDOW_SIZE = 20


class AnomalyDetector:
    """
    基於統計的 KPI 異常偵測器

    每個 Session 維護獨立的 KPI 歷史序列，偵測：
      1. 常數高值（如連續 99.9）
      2. 超出正常區間的穩定常數
      3. Z-score 離群點
    """

    def __init__(self):
        self._history: dict[str, deque] = defaultdict(
            lambda: deque(maxlen=WINDOW_SIZE)
        )
        self._lock = threading.Lock()

    def cleanup(self, session_id: str) -> None:
        """Session 結束時釋放歷史資料"""
        with self._lock:
            self._history.pop(session_id, None)

    def _is_constant_anomaly(self, values: list[float]) -> bool:
        """偵測常數序列（標準差極小且數值可疑）"""
        if len(values) < 3:
            return False
        mean = sum(values) / len(values)
        variance = sum((v - mean) ** 2 for v in values) / len(values)
        std = math.sqrt(variance)
        if std > 0.05:
            return False
        # 常數且偏高（惡意 DoS 特徵 kpi=99.9）
        if mean >= 99.0:
            return True
        # 常數但超出正常 KPI 區間
        if mean < KPI_NORMAL_LOW or mean > KPI_NORMAL_HIGH:
            return True
        return False

    def _zscore_anomaly(self, values: list[float]) -> bool:
        """以 Z-score 偵測最新一筆是否為離群值"""
        if len(values) < MIN_SAMPLES_ZSCORE:
            return False
        mean = sum(values) / len(values)
        variance = sum((v - mean) ** 2 for v in values) / len(values)
        std = math.sqrt(variance)
        if std < 0.01:
            return False
        latest = values[-1]
        z = abs(latest - mean) / std
        return z > ZSCORE_THRESHOLD

    def check(self, session_id: str, kpi_value) -> tuple[bool, str]:
        """
        檢查 KPI 值是否異常。

        Returns:
            (is_anomaly, detail_reason)
            is_anomaly=True 表示應攔截
        """
        try:
            kpi = float(kpi_value)
        except (TypeError, ValueError):
            return False, ""

        with self._lock:
            hist = self._history[session_id]
            hist.append(kpi)
            values = list(hist)

        if self._is_constant_anomaly(values):
            logging.warning(
                f"[ANOMALY] session={session_id} constant KPI pattern "
                f"mean={sum(values)/len(values):.2f} n={len(values)}"
            )
            return True, "constant_kpi_pattern"

        if self._zscore_anomaly(values):
            logging.warning(
                f"[ANOMALY] session={session_id} Z-score outlier "
                f"latest={values[-1]:.2f}"
            )
            return True, "zscore_outlier"

        return False, ""
