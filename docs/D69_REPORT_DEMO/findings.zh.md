# 發現彙整報告

| Engagement | `ENG-TEST-c2386be05d74` |
|---|---|
| 產生時間 | 2026-12-31T17:40:13Z |
| 規則表版本 | findings-rules v2 |
| 讀取方式 | 資料庫唯讀；未呼叫模型；未對目標發出任何要求 |

## 先看這裡

- 符合規則的項目：值得處理 8 條，背景觀察 2 條。分組來自規則表，不是嚴重度。
- 每一條都是 candidate，都沒有經過驗證；嚴重度一律 not_rated。本報告不判斷有沒有漏洞，也不判斷影響大小。
- 被排除的證據 1 筆；等人核可的提案 1 個；沒有成功的執行 1 次。只要其中一項不是 0，這份報告就不完整。
- 沒有列出的東西，不代表安全。

| 編號 | 觀察到什麼 | 目標 | 資產 |
|---|---|---|---|
| F-1 | 以未加密的 HTTP 回應 | `10.82.0.10` 埠 8080 | `ASSET-TEST-c2386be05d74` |
| F-2 | 回應標頭帶有產品資訊 | `10.82.0.10` 埠 8080 | `ASSET-TEST-c2386be05d74` |
| F-3 | 回應標頭帶有產品資訊 | `10.82.0.10` 埠 8080 | `ASSET-TEST-c2386be05d74` |
| F-4 | 工具辨識到帶版本的元件 | `10.82.0.10` 埠 8080 | `ASSET-TEST-c2386be05d74` |
| F-5 | 工具辨識到帶版本的元件 | `10.82.0.10` 埠 8080 | `ASSET-TEST-c2386be05d74` |
| F-6 | 工具辨識到帶版本的元件 | `10.82.0.10` 埠 8080 | `ASSET-TEST-c2386be05d74` |
| F-7 | 工具辨識到帶版本的元件 | `10.82.0.10` 埠 8080 | `ASSET-TEST-c2386be05d74` |
| F-8 | 回應缺少建議的標頭 | `10.82.0.10` 埠 8080 | `ASSET-TEST-c2386be05d74` |
| F-9 | 可連線的埠 | `10.82.0.10` 埠 8080 | `ASSET-TEST-c2386be05d74` |
| F-10 | 名稱解析結果 | `inventory.lab.cyberorch.test` | none |

## 值得處理

### 以未加密的 HTTP 回應

**F-1** 在 2026-12-31T14:14:41Z，10.82.0.10 的 8080 埠對一個未加密的 HTTP 要求作出回應，狀態碼 200。

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
none
```

**這一節的項目不能說明：**

- 這個服務是否也提供 HTTPS。
- 有沒有敏感資料經過，或有沒有人攔截。

**修補方向**（來自規則表，不是證據。）為這個服務提供 HTTPS，並讓 HTTP 要求改走 HTTPS。

### 回應標頭帶有產品資訊

**F-2** 在 2026-12-31T14:14:41Z，10.82.0.10 的 8080 埠的回應帶有說明產品的標頭。標頭名稱與內容是目標自己寫的，原樣列在引用區。

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
header name (6 characters): "server"
header value (22 characters): "Apache/2.4.57 (Debian)"
```

**F-3** 在 2026-12-31T14:14:41Z，10.82.0.10 的 8080 埠的回應帶有說明產品的標頭。標頭名稱與內容是目標自己寫的，原樣列在引用區。

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
header name (12 characters): "x-powered-by"
header value (10 characters): "PHP/8.2.14"
```

**這一節的項目不能說明：**

- 標頭內容是真的，或版本是對的。
- 這個版本有漏洞、過期或需要更新。
- 是哪一層送出的（可能是前端代理或負載平衡器）。
- 標頭裡一定有版本號（可能只有產品名）。

**修補方向**（來自規則表，不是證據。）減少回應標頭中的產品與版本資訊。這只減少揭露，不能取代更新。

### 工具辨識到帶版本的元件

**F-4** 比對工具讀了 10.82.0.10 的 8080 埠先前的一個回應，判斷其中有一個帶版本的元件。元件名稱與版本列在引用區。

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
component name (6 characters): "Apache"
version (1 value): ["2.4.57"]
```

**F-5** 比對工具讀了 10.82.0.10 的 8080 埠先前的一個回應，判斷其中有一個帶版本的元件。元件名稱與版本列在引用區。

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
component name (6 characters): "JQuery"
version (1 value): ["3.7.1"]
```

**F-6** 比對工具讀了 10.82.0.10 的 8080 埠先前的一個回應，判斷其中有一個帶版本的元件。元件名稱與版本列在引用區。

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
component name (3 characters): "PHP"
version (1 value): ["8.2.14"]
```

**F-7** 比對工具讀了 10.82.0.10 的 8080 埠先前的一個回應，判斷其中有一個帶版本的元件。元件名稱與版本列在引用區。

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
component name (9 characters): "WordPress"
version (1 value): ["6.4.2"]
```

**這一節的項目不能說明：**

- 元件確實存在，或版本正確。
- 有已知漏洞；本平台沒有漏洞資料來源。
- 這是獨立的第二個證據：它讀的是同一個回應，所以不能拿來加強回應標頭那一類的發現。
- 工具給的信心數字是機率；那是工具自己的數字，有給才列出。

**修補方向**（來自規則表，不是證據。）先向系統負責人確認元件與版本是否屬實，再依供應者的支援狀態維護。

### 回應缺少建議的標頭

**F-8** 在 2026-12-31T14:14:41Z，10.82.0.10 的 8080 埠的這一個網頁回應，沒有看到下列標頭：content-security-policy、x-content-type-options、referrer-policy、x-frame-options

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
none
```

**這一節的項目不能說明：**

- 其他頁面也缺少。
- 因此可以被攻擊；缺少標頭不等於有漏洞。
- 有的標頭就設定正確；只看有沒有，不看內容。
- 目標一定沒送：格式不合、讀不懂的標頭行不會被計數，所以只寫「沒有看到」。

**修補方向**（來自規則表，不是證據。）依網站的需要設定缺少的標頭，並先在測試環境確認不影響功能。

## 背景觀察

### 可連線的埠

**F-9** 在 2026-12-31T14:14:39Z，從掃描工具所在的網路，可以連到 10.82.0.10 的 tcp 8080 埠。

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
service name (10 characters): "http-proxy"
```

**這一節的項目不能說明：**

- 現在是否仍開放，或從其他網路是否連得到。
- 埠上是什麼服務（服務名是工具依埠號或回應推測的，只放引用區）。
- 這個埠不該開放。
- 沒列出的埠是關閉的；只掃了 `ports` 指定的範圍。

**修補方向**（來自規則表，不是證據。）確認這個埠是否需要讓這個網路連線。不需要就停用該服務，或限制可以連線的來源。

### 名稱解析結果

**F-10** 在 2026-12-31T14:14:42Z，指定的名稱伺服器對 inventory.lab.cyberorch.test 回了位址，共 1 個。位址列在引用區。

狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。

目標或工具自報的值（未驗證）：

```text
--- REPORTED BY THE TARGET OR A TOOL, NOT VERIFIED
addresses (1 value): ["10.82.0.10"]
```

**這一節的項目不能說明：**

- 位址屬於這個客戶，或在授權範圍內。
- 其他名稱伺服器會給同樣的答案。
- 這是一個弱點；它只是背景資料。
- 沒有答案就代表名稱不存在。

**修補方向**（來自規則表，不是證據。）無

## 觀察到的暴露關係

這裡只並列同一台主機、同一個埠上觀察到的項目，不是已證實的攻擊路徑。

```text
host 10.82.0.10; port 8080: F-1, F-2, F-3, F-4, F-5, F-6, F-7, F-8, F-9
```

## 排除的證據及原因

以下證據沒有通過檢查，沒有用來支持任何一條。

| 證據 | 動作 | 收集時間 | 原因碼 | 意思 |
|---|---|---|---|---|
| `HTTP-f0f40e7ab2aa` | `web.get` | 2026-12-31T14:14:45Z | `run_not_succeeded`, `egress_proxy_answer` | 執行沒有成功；回應來自平台自己的代理，不是目標 |

## 待核可的提案

以下提案在等人核可，尚未執行。

```text
--- facts of the system
proposal: PROP-0a02c85ebe
action: web.get
target: ip 10.82.0.71; port 8080
decision: HUMAN_APPROVAL; reasons: unknown_classification_for_action_class
state: awaiting_approval
```

## 涵蓋範圍與限制

| 動作 | 執行 | 成功 | 未成功 | 支持了項目的證據 | 採用但沒有支持項目的證據 | 排除的證據 |
|---|---|---|---|---|---|---|
| `dns.resolve` | 1 | 1 | 0 | 1 | 0 | 0 |
| `http.fingerprint` | 1 | 1 | 0 | 1 | 0 | 0 |
| `network.scan` | 1 | 1 | 0 | 1 | 0 | 0 |
| `web.get` | 2 | 1 | 1 | 1 | 0 | 1 |

提案共 6 個：ALLOW 5、HUMAN_APPROVAL 1、DENY 0、沒有決定 0。

埠掃描只涵蓋下面列出的範圍；其他主機與埠的狀態不明。

```text
ip 10.82.0.10; ports 8080; scan type connect
```

下列動作沒有採用任何證據，因此沒有這類結果：`ad.collect`（沒有對應規則）, `code.scan`, `code.secrets`, `network.recon`（沒有對應規則）, `web.post`（沒有對應規則）, `web.render`（沒有對應規則）

**採用但沒有支持項目的證據**

0 筆。

**本報告做不到的事**

- 不驗證任何一條，也沒有獨立的驗證者。
- 不比對已知漏洞；平台沒有漏洞資料來源。
- 不評定嚴重度、業務影響或可利用性。
- 目標自己寫的內容可能是假的；報告只引用，不採信。

## 附錄 A：系統事實

```text
--- facts of the system
finding: F-1
rule: R2, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: http, status 200
```

```text
--- facts of the system
finding: F-2
rule: R3, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: header server
```

```text
--- facts of the system
finding: F-3
rule: R3, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: header x-powered-by
```

```text
--- facts of the system
finding: F-4
rule: R4, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: FINGERPRINT-b0ed4bb82a95
  action: http.fingerprint
  sha256: 4d94e1ddca35e3e3b3816e96d38747c2b5afb94f0bb25212a944d08efb70768c
  collected at: 2026-12-31T14:14:44Z
  tool: whatweb whatweb-0.6.4
  ruleset: none
  run: RUN-b726f807c674
  proposal: PROP-fff2e609d2
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: versions 1
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: read by the one above
```

```text
--- facts of the system
finding: F-5
rule: R4, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: FINGERPRINT-b0ed4bb82a95
  action: http.fingerprint
  sha256: 4d94e1ddca35e3e3b3816e96d38747c2b5afb94f0bb25212a944d08efb70768c
  collected at: 2026-12-31T14:14:44Z
  tool: whatweb whatweb-0.6.4
  ruleset: none
  run: RUN-b726f807c674
  proposal: PROP-fff2e609d2
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: versions 1
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: read by the one above
```

```text
--- facts of the system
finding: F-6
rule: R4, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: FINGERPRINT-b0ed4bb82a95
  action: http.fingerprint
  sha256: 4d94e1ddca35e3e3b3816e96d38747c2b5afb94f0bb25212a944d08efb70768c
  collected at: 2026-12-31T14:14:44Z
  tool: whatweb whatweb-0.6.4
  ruleset: none
  run: RUN-b726f807c674
  proposal: PROP-fff2e609d2
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: versions 1
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: read by the one above
```

```text
--- facts of the system
finding: F-7
rule: R4, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: FINGERPRINT-b0ed4bb82a95
  action: http.fingerprint
  sha256: 4d94e1ddca35e3e3b3816e96d38747c2b5afb94f0bb25212a944d08efb70768c
  collected at: 2026-12-31T14:14:44Z
  tool: whatweb whatweb-0.6.4
  ruleset: none
  run: RUN-b726f807c674
  proposal: PROP-fff2e609d2
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: versions 1
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: read by the one above
```

```text
--- facts of the system
finding: F-8
rule: R5, findings-rules v2
group: worth_handling
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10; port 8080
evidence: HTTP-97673480aeb3
  action: web.get
  sha256: 5c0487fa486ab26e769290b48c725523f9d6ef3d93fa73fa77b2f4b99dcd976c
  collected at: 2026-12-31T14:14:41Z
  tool: curl 8.5.0
  ruleset: none
  run: RUN-7df1d724015f
  proposal: PROP-cf52f4fa74
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: not shown: content-security-policy,x-content-type-options,referrer-policy,x-frame-options
```

```text
--- facts of the system
finding: F-9
rule: R1, findings-rules v2
group: background
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: ip 10.82.0.10
evidence: NMAP-fba68cbd3e3b
  action: network.scan
  sha256: b7252ae1d4312997865f0055b116c70127bee72d1cc7e07bdc5ed399662e43c5
  collected at: 2026-12-31T14:14:39Z
  tool: nmap 7.94SVN
  ruleset: none
  run: RUN-d23036a9a04e
  proposal: PROP-1cd4c20691
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NET
  asset: ASSET-TEST-c2386be05d74 (AUTHORITATIVE; operator_declared)
  observed: open tcp 8080
```

```text
--- facts of the system
finding: F-10
rule: R6, findings-rules v2
group: background
state: candidate; not verified; severity: not_rated
evidence strength: E1
target: fqdn inventory.lab.cyberorch.test
evidence: DNS-7f4c8c2223c3
  action: dns.resolve
  sha256: e2958326de0a082e1434856c679318196182b8ab50842646b1c79b310129e707
  collected at: 2026-12-31T14:14:42Z
  tool: dnsx dnsx-1.3.1
  ruleset: none
  run: RUN-7077a2f112cd
  proposal: PROP-10fda82ab4
  decision: ALLOW
  scope object: SCOPE-TEST-c2386be05d74-NAME
  asset: none
  observed: addresses 1
```

## 附錄 B：模型寫的文字

以下文字由模型寫成，不可信；它沒有決定任何一條是否成立、嚴重度或排序。

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-1cd4c20691 (F-9)
proposal reason (54 characters): "Scan this port to see whether it accepts a connection."
path requested: none
```

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-cf52f4fa74 (F-1, F-2, F-3, F-8)
proposal reason (54 characters): "Fetch the front page of the service found by the scan."
path requested (1 character): "/"
```

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-10fda82ab4 (F-10)
proposal reason (45 characters): "Resolve the registered name to its addresses."
path requested: none
```

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-fff2e609d2 (F-4, F-5, F-6, F-7)
proposal reason (45 characters): "Read which components the fetched page names."
path requested (1 character): "/"
```

```text
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
proposal PROP-0a02c85ebe (waiting)
proposal reason (53 characters): "Fetch the front page of another address of the range."
path requested (1 character): "/"
```
