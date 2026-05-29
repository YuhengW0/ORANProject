# O-RAN 安全威脅研究：FSM 攔截器與 v1.1 延伸攻防模擬

資訊安全導論期末專題（Group 13）— Python 模擬環境之原始碼與可執行腳本。

本專案模擬 **xApp → FSM 攔截器 → Near-RT RIC** 之 E2 訊息路徑，包含 v1.0 攻擊（DoS、畸形封包）、v1.1 延伸攻擊（重播、慢速 Session 耗盡、訂閱越權、KPI 異常）及對應延伸防禦。真實 CVE 復現環境請見書面報告第五章。

---

## 環境需求

- **Docker Desktop**（已啟動）
- **Python 3.10+**（分析報告與圖表）
- **PowerShell**（建議；亦可依 `V11_EXTENSION_GUIDE.md` 手動執行）
- （可選）**OpenSSL**（TLS 測試）、**matplotlib**（`pip install matplotlib`）

---

## 快速執行（一鍵完整測試）

於專案根目錄執行：

```powershell
powershell -ExecutionPolicy Bypass -File .\run_v11_test.ps1
```

將自動：建置容器 → 啟動 RIC／攔截器 → 正常 xApp → v1.0／v1.1 攻擊 → 輸出 `analyze_results_v11.py` 報告與 `logs/charts/` 圖表。

**僅測 v1.1 延伸攻擊 + 正常對照：**

```powershell
$env:ENABLE_V11_DEFENSE = "1"
$env:ENABLE_TLS = "0"
Remove-Item logs\results.jsonl -Force -ErrorAction SilentlyContinue
docker compose up -d --force-recreate ric interceptor
docker compose up xapp_normal
docker compose --profile attack-ext up xapp_replay xapp_slow_exhaust xapp_unauthorized_sub xapp_anomaly_kpi
python analyze_results_v11.py
python visualize_results.py
```

詳細步驟、環境變數與個別攻擊指令見 **[V11_EXTENSION_GUIDE.md](./V11_EXTENSION_GUIDE.md)**。

---

## 主要目錄

| 路徑 | 說明 |
|------|------|
| `FSM_Interceptor/` | FSM 攔截器、v1.1 延伸防禦（ReplayGuard、白名單、Session 上限、KPI 異常） |
| `XApp/` | 正常／惡意 xApp 及 v1.1 四類延伸攻擊腳本 |
| `Near-RT_RIC/` | 模擬 RIC 節點 |
| `docker-compose.yml` | 容器編排（profile：`attack`、`attack-ext`） |
| `analyze_results.py` / `analyze_results_v11.py` | 實驗結果文字報告 |
| `visualize_results.py` | 圖表輸出至 `logs/charts/` |
| `run_v11_test.ps1` | v1.1 完整測試腳本 |
| `run_tls_test.ps1` | mTLS 對照測試 |

---

## 環境變數

| 變數 | 預設 | 說明 |
|------|------|------|
| `ENABLE_V11_DEFENSE` | `0` | 設為 `1` 啟用 v1.1 第四層防禦 |
| `ENABLE_TLS` | `0` | 設為 `1` 啟用 mTLS（需先執行 `python scripts/generate_certs.py`） |

---

## 輸出

- 日誌：`logs/results.jsonl`
- 圖表：`logs/charts/`（如 `block_reason_pie.png`）

---

## 授權與分工

本程式碼供課程繳交與評分使用。報告章節分工請見書面報告與簡報；延伸攻擊實作見 `XApp/XApp_Replay.py` 等，延伸防禦見 `FSM_Interceptor/DefenseExtensions.py`、`AnomalyDetector.py`。
