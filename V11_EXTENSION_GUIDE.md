# O-RAN Project v1.1 Extension Guide & Test Commands


## 1. Extension Overview

### 1.1 Extended Attack Scenarios (Member A)

| ID | Attack Type | New File | Docker Service | Compose Profile |
|----|-------------|----------|----------------|-----------------|
| ATTACK-3 | 重播攻擊（Replay） | `XApp/XApp_Replay.py` | `xapp_replay` | `attack-ext` |
| ATTACK-4 | 慢速 Session 耗盡 | `XApp/XApp_SlowExhaust.py` | `xapp_slow_exhaust` | `attack-ext` |
| ATTACK-5 | 訂閱越權 / 權限提升 | `XApp/XApp_UnauthorizedSub.py` | `xapp_unauthorized_sub` | `attack-ext` |
| ATTACK-6 | KPI 異常（合法 Setup 後固定 99.9） | `XApp/XApp_AnomalyKpi.py` | `xapp_anomaly_kpi` | `attack-ext` |

> v1.0 攻擊（DoS、畸形封包）仍在 `XApp/XApp_Malicious.py`，profile 為 `attack`，**未修改攻擊邏輯**。

---

### 1.2 Extended Defense & Infrastructure (Member B)

| ID | Feature | New File | Enable When |
|----|---------|----------|-------------|
| DEF-4 | KPI 統計異常偵測（第四層） | `FSM_Interceptor/AnomalyDetector.py` | `ENABLE_V11_DEFENSE=1` |
| DEF-5 | 重播 / 白名單 / Session 上限 | `FSM_Interceptor/DefenseExtensions.py` | `ENABLE_V11_DEFENSE=1` |
| DEF-6 | mTLS 加密通訊 | `common/tls_helper.py` | `ENABLE_TLS=1` |
| DEF-7 | 憑證產生腳本 | `scripts/generate_certs.py`、`scripts/openssl.cnf` | 手動執行 |
| — | xApp 統一傳輸層（支援 TLS） | `XApp/e2_transport.py` | 所有 xApp 共用 |

**第四層防禦攔截 reason：**

| Block Reason | Protection Target |
|--------------|-------------------|
| `replay_stale_timestamp` | 過期時間戳重播 |
| `replay_duplicate_seq` | 重複 seq 重播 |
| `unauthorized_ran_function` | 非法 `ran_function_id` |
| `unauthorized_action_type` | 非法 `action_type` |
| `session_limit` | 慢速 Session 耗盡（並發上限 40） |
| `anomaly_kpi` | 恆定異常 KPI（如 99.9） |

---

### 1.3 Analysis & Visualization

| Feature | New File | Description |
|---------|----------|-------------|
| v1.1 延伸報告 | `analyze_results_v11.py` | 呼叫 v1.0 `analyze_results.py` 後追加統計區塊 |
| 圖表產生 | `visualize_results.py` | 輸出至 `logs/charts/` |
| 圖表依賴 | matplotlib | `pip install matplotlib` |

---

### 1.4 One-Click Test Scripts

| Script | Purpose |
|--------|---------|
| `run_v11_test.ps1` | 延伸攻擊 + 延伸防禦 + 報告 + 圖表 |
| `run_tls_test.ps1` | 明文 TCP 與 mTLS 對照實驗 |

> 腳本內含 `Set-Location $PSScriptRoot`，可在任意目錄透過 `-File` 呼叫，無需手動 `cd`。

---

### 1.5 Minimally Modified v1.0 Files (Not Rewritten)

| File | Change Summary |
|------|----------------|
| `FSM_Interceptor/FSM_Interceptor.py` | 掛載 v1.1 防禦、Session 上限、TLS；**預設關閉時等同 v1.0** |
| `Near-RT_RIC/RICNode.py` | 可選 TLS |
| `XApp/XApp_Normal.py`、`XApp/XApp_Malicious.py` | 連線改為 `e2_transport`；業務邏輯不變 |
| `docker-compose.yml` | 新增服務與環境變數 |
| `XApp/Dockerfile`、`FSM_Interceptor/Dockerfile`、`Near-RT_RIC/Dockerfile` | 建置上下文調整 |

**未修改的 v1.0 核心檔案：** `analyze_results.py`、`XApp_Malicious.py` 攻擊流程、`Metrics.py` 等。

---

## 2. Prerequisites

- **Docker Desktop** 已啟動
- **PowerShell** 或 **bash**（本機執行分析腳本）
- **Python 3.10+**
- （TLS 測試）系統已安裝 **OpenSSL** 並在 PATH 中

進入專案根目錄（依實際解壓路徑調整）：

```powershell
# 範例：先進入你 clone / 解壓的目錄
Set-Location path\to\ORANProject
```

---

## 3. Environment Variables

| Variable | Default | When Set to `1` |
|----------|---------|-----------------|
| `ENABLE_V11_DEFENSE` | `0` | 啟用第四層防禦（重播/白名單/KPI/Session 上限） |
| `ENABLE_TLS` | `0` | 啟用 mTLS 加密通訊 |
| `CERT_DIR` | `/app/certs` | 容器內憑證目錄（一般無需修改） |

---

## 4. Test Commands

### 4.1 Full v1.1 Test (One-Click)

```powershell
powershell -ExecutionPolicy Bypass -File .\run_v11_test.ps1
```

---

### 4.2 Full v1.1 Test (Manual)

```powershell
$env:ENABLE_V11_DEFENSE = "1"
$env:ENABLE_TLS = "0"

Remove-Item logs/results.jsonl -Force -ErrorAction SilentlyContinue

docker compose build
docker compose up -d --force-recreate ric interceptor
Start-Sleep -Seconds 5

docker compose up xapp_normal
docker compose --profile attack up xapp_malicious
docker compose --profile attack-ext up xapp_replay xapp_slow_exhaust xapp_unauthorized_sub xapp_anomaly_kpi

pip install matplotlib
python analyze_results_v11.py
python visualize_results.py
```

---

### 4.3 Individual Extension Attack Tests

先啟動核心服務：

```powershell
$env:ENABLE_V11_DEFENSE = "1"
$env:ENABLE_TLS = "0"
docker compose up -d --force-recreate ric interceptor
Start-Sleep -Seconds 5
```

| 攻擊 | 命令 |
|------|------|
| 重播 | `docker compose --profile attack-ext up xapp_replay` |
| 慢速耗盡 | `docker compose build xapp_slow_exhaust` 後 `docker compose --profile attack-ext up xapp_slow_exhaust` |
| 訂閱越權 | `docker compose --profile attack-ext up xapp_unauthorized_sub` |
| KPI 異常 | `docker compose --profile attack-ext up xapp_anomaly_kpi` |

---

### 4.4 Analysis Report

```powershell
python analyze_results_v11.py
# 或指定日誌
python analyze_results_v11.py logs/results.jsonl
```

**【v1.1 延伸防禦攔截統計】** 區塊格式與 v1.0 **【攔截原因分佈】** 一致（含次數、占比、進度條），例如：

- 訂閱越權-RAN ID (Unauthorized RAN Function)
- KPI 異常偵測 (KPI Anomaly Detection)
- 重播-過期時間戳 (Replay Stale Timestamp)
- Session 上限 (Session Limit)

---

### 4.5 Visualization Charts

```powershell
pip install matplotlib
python visualize_results.py
```

輸出：`logs/charts/`（`block_reason_pie.png` 等）

---

### 4.6 TLS / mTLS Comparison Test

```powershell
python scripts/generate_certs.py
powershell -ExecutionPolicy Bypass -File .\run_tls_test.ps1
```

---

### 4.7 Stop Containers (Optional)

```powershell
docker compose down
```

---

## 5. Expected Results (v1.1 Full Test)

| Test Item | Expected Outcome |
|-----------|------------------|
| 正常 xApp | 全程通過，攔截率 ≈ 0% |
| 重播攻擊 | `replay_stale_timestamp`、`replay_duplicate_seq` |
| 慢速耗盡（45 連線） | 約 5 條 `session_limit` |
| 訂閱越權 | `unauthorized_ran_function`、`unauthorized_action_type` |
| KPI 異常 | 約 6 次 `anomaly_kpi` |
| TLS 明文 | 日誌 `transport=plain TCP` |
| TLS 加密 | 日誌 `transport=TLS+mTLS` |

---

## 6. Code & Output Style (Aligned with v1.0)

| 項目 | v1.0 慣例 | v1.1 延伸對齊方式 |
|------|-----------|-------------------|
| xApp 日誌 | `%(asctime)s [XApp-Normal] %(message)s` | 延伸 xApp 使用 `[XApp-Replay]` 等相同格式 |
| 分析報告 | `analyze_results.py` 區塊標題 + 表格 + `█` 進度條 | `analyze_results_v11.py` 直接 `import` v1.0 並追加同版式區塊 |
| 錯誤提示 | `Error: ...` / `Hint: ...`（英文） | 延伸腳本沿用相同英文提示 |
| 報告正文 | 繁體中文 + 英文括號說明 | v1.1 原因標籤同格式，如 `KPI 異常偵測 (KPI Anomaly Detection)` |
| 環境開關 | 無 | `ENABLE_V11_DEFENSE=0` 且 `ENABLE_TLS=0` 時等同 v1.0 |

---

## 7. New File Tree (v1.1 Only)

```
<project-root>/
├── V11_EXTENSION_GUIDE.md
├── run_v11_test.ps1
├── run_tls_test.ps1
├── analyze_results_v11.py
├── visualize_results.py
├── common/tls_helper.py
├── scripts/generate_certs.py
├── scripts/openssl.cnf
├── certs/
├── XApp/
│   ├── XApp_Replay.py
│   ├── XApp_SlowExhaust.py
│   ├── XApp_UnauthorizedSub.py
│   ├── XApp_AnomalyKpi.py
│   └── e2_transport.py
└── FSM_Interceptor/
    ├── AnomalyDetector.py
    └── DefenseExtensions.py
```

---

*Document version: v1.1 — Portable test guide for team handoff*
