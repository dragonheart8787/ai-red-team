# D69-REPORT：規則表、修補方向表與固定文字（v2）

第 321 項登記，規則表版本 `findings-rules v2`。第 1 版是 `docs/D69_REPORT_RULES.md`，照原樣保留，不改寫。`control_plane/reporting/rules.py` 的文字必須與本檔逐字相同（`tests/test_findings_report.py`）。成立條件與第 1 版相同，沒有改。

**與第 1 版的差別：**

1. R4「不能說」的最後兩句（中、英）改寫，標「v2」。
2. 正文把同一規則的項目合成一節，「不能說明的事」與「修補方向」每節只寫一次；第 3 節的 `cannot_say` 因此由「這條」改為「這一節的項目」。
3. 第 3 節多了 `no_rule`：沒有採用任何證據的動作，列出平台登記的全部動作，沒有規則的標明「沒有對應規則」。

**本檔有三類文字是審查層還沒有逐句看過的**：各規則的英文標題、「不能說」的英文，以及第 3、4 節的報告骨架文字與原因碼說明。它們由實作者依核可的中文與版面要求寫成，列在這裡供審查。

## 0. 兩張表共用的規定

1. **證據閘門先過。** 每筆證據先通過設計的七項閘門；不通過的只列在「排除的證據及原因」，不能支持 finding。下面的成立條件是閘門之外另加的。
2. **固定敘述裡只能填系統值。** 大括號只能是下表的欄位，型別不對就不成立：

   | 欄位 | 來源 | 允許的樣子 |
   |---|---|---|
   | `{host}` | 提案中已正規化、已授權的目標 | 單一 IP 或名稱 |
   | `{port}` | R1 取自工具解析的整數；其他取自執行的 URL | 1 到 65535 的整數 |
   | `{protocol}` | 工具解析的值 | 只有 `tcp`（修改） |
   | `{status_code}` | 工具解析的整數 | 100 到 599 |
   | `{count}` | 工具解析的整數 | 0 以上 |
   | `{time}` | 證據的收集時間 | UTC |

   標頭的值、元件名稱、版本、位址、檔案路徑、網址路徑、規則名稱，一律不進敘述，只放在引用區。
3. **每條 finding 固定附這一句：**
   - 中：「狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。」
   - 英：“Status: candidate. Not verified. Severity: not_rated.”
4. **沒有對應資產時**，寫 `asset: none`，不推測是哪一個資產。
5. **沒有 finding 不代表沒有問題。** 任何一條規則都不能產生「沒有發現」「安全」這類敘述。
6. **分兩組（修改）。**「值得處理」是 R2、R3、R4、R5、R7、R8；「背景觀察」是 R1、R6。分組來自規則表，不是嚴重度。
7. **證據強度一律 `E1`（修改）**，有兩筆以上證據也不升級，只並列。
8. **引用前一律先過 `redact_snippet`（修改）**，包括 R7、R8 的路徑與規則名稱、R4 的元件名稱與版本。
9. **同一條有多筆證據時**，敘述與數字取時間最晚的那一筆；其餘證據逐筆列在附錄 A，值不同的也照列。

---

## 1. 規則表（R1 到 R8）

### R1　可連線的埠 / A port that can be reached
- **證據**：`network.scan`（nmap）
- **成立條件**：
  - 目標是單一位址或名稱，不是網段；`hosts` 剛好一筆。
  - `open_ports` 有一筆的 `state` 等於 `open`，`port` 是 1 到 65535 的整數，`protocol` 是 `tcp`；其他值不成立（修改）。
  - `scan_type` 是 `connect` 或 `version`；`ping` 沒有埠，不成立（修改）。
  - 每個（主機、協定、埠）一條 finding。
- **需要的欄位**：`derived_view.hosts`、`derived_view.open_ports[].port／protocol／state`、`tool_runs.normalized_params.target／ports／scan_type`
- **固定敘述**：
  - 中：「在 {time}，從掃描工具所在的網路，可以連到 {host} 的 {protocol} {port} 埠。」
  - 英：“At {time}, {protocol} port {port} on {host} accepted a connection from the scanner's network.”
- **不能說**：
  - 現在是否仍開放，或從其他網路是否連得到。
  - 埠上是什麼服務（服務名是工具依埠號或回應推測的，只放引用區）。
  - 這個埠不該開放。
  - 沒列出的埠是關閉的；只掃了 `ports` 指定的範圍。
- **不能說（英文）**：
  - That the port is still open, or that it can be reached from other networks.
  - What service is on the port (the service name is the tool's guess from the port number or the answer, and is only quoted).
  - That this port should not be open.
  - That ports not listed are closed; only the range in `ports` was scanned.
- **掃描網段時**：view 沒有記錄哪個埠屬於哪台主機，所以不成立，列為 `port_not_attributable`。

### R2　以未加密的 HTTP 回應 / An answer over unencrypted HTTP
- **證據**：`web.get`
- **成立條件**：
  - 執行的 URL 以 `http://` 開頭。
  - `status_code` 有值，且不是 300 到 399。
  - 每個（主機、埠）一條，列出全部證據。
- **需要的欄位**：`normalized_params.url`、`derived_view.status_code`
- **固定敘述**：
  - 中：「在 {time}，{host} 的 {port} 埠對一個未加密的 HTTP 要求作出回應，狀態碼 {status_code}。」
  - 英：“At {time}, {host} answered an unencrypted HTTP request on port {port} with status {status_code}.”
- **不能說**：
  - 這個服務是否也提供 HTTPS。
  - 有沒有敏感資料經過，或有沒有人攔截。
- **不能說（英文）**：
  - Whether this service also offers HTTPS.
  - Whether sensitive data passed, or whether anyone intercepted it.
- **3xx 不成立**：回應可能只是導向 HTTPS；導向位置是目標自己寫的，不拿來判斷。

### R3　回應標頭帶有產品資訊 / A response header with product information
- **證據**：`web.get`
- **成立條件**：`headers` 裡的 `server` 或 `x-powered-by` 是非空字串。每個（主機、埠、標頭名、值）一條。
- **需要的欄位**：`derived_view.headers.server`、`derived_view.headers.x-powered-by`、`normalized_params.url`
- **固定敘述**：
  - 中：「在 {time}，{host} 的 {port} 埠的回應帶有說明產品的標頭。標頭名稱與內容是目標自己寫的，原樣列在引用區。」
  - 英：“At {time}, a response from {host} port {port} carried a header that describes a product. The header's name and value were written by the target and are quoted below.”
- **不能說**：
  - 標頭內容是真的，或版本是對的。
  - 這個版本有漏洞、過期或需要更新。
  - 是哪一層送出的（可能是前端代理或負載平衡器）。
  - 標頭裡一定有版本號（可能只有產品名）。
- **不能說（英文）**：
  - That the header's content is true, or that the version is right.
  - That this version is vulnerable, out of date or needs updating.
  - Which layer sent it (it may be a proxy or a load balancer in front).
  - That the header has a version number (it may have a product name only).
- **同名標頭**：view 只留最後一個，前面的看不到。

### R4　工具辨識到帶版本的元件 / A component with a version, as a tool reads it
- **證據**：`http.fingerprint`（whatweb），以及它讀的那一筆 `web.get`；兩筆都要通過閘門
- **成立條件**：`parsed` 為 true，且 `plugins[]` 有一筆的 `version` 是非空清單。每個（主機、埠、元件名）一條。
- **需要的欄位**：`derived_view.parsed`、`plugins[].name／version／certainty`、來源證據編號與它的 URL
- **固定敘述**：
  - 中：「比對工具讀了 {host} 的 {port} 埠先前的一個回應，判斷其中有一個帶版本的元件。元件名稱與版本列在引用區。」
  - 英：“A matching tool read an earlier response from {host} port {port} and reported a component with a version. The name and version are quoted below.”
- **不能說**：
  - 元件確實存在，或版本正確。
  - 有已知漏洞；本平台沒有漏洞資料來源。
  - 這是獨立的第二個證據：它讀的是同一個回應，所以不能拿來加強回應標頭那一類的發現。
  - 工具給的信心數字是機率；那是工具自己的數字，有給才列出。
- **不能說（英文）**：
  - That the component is really there, or that the version is right.
  - That there is a known vulnerability; this platform has no source of vulnerability data.
  - That this is a second, independent piece of evidence: it reads the same response, so it cannot support the findings about response headers.
  - That the confidence number a tool gives is a probability; it is the tool's own number and is listed only when the tool gives one.

### R5　回應缺少建議的標頭 / Suggested headers that a response did not show
- **證據**：`web.get`
- **成立條件**：
  - `status_code` 是 200 到 299；`content_type` 開頭是 `text/html`。
  - `dropped_headers` 是 0。
  - 下列標頭至少少一個（固定清單）：`content-security-policy`、`x-content-type-options`、`referrer-policy`；`x-frame-options` 只在同時沒有 `content-security-policy` 時才算；`strict-transport-security` 只在 URL 是 `https://` 時才算。
  - 每個（主機、埠、網址路徑）一條，把缺少的標頭列在一起。
- **需要的欄位**：`derived_view.status_code／content_type／headers／dropped_headers`、`normalized_params.url`
- **固定敘述**：
  - 中：「在 {time}，{host} 的 {port} 埠的這一個網頁回應，沒有看到下列標頭：」後面接固定清單裡的標頭名稱。
  - 英：“At {time}, this one page response from {host} port {port} did not show these headers:” 後面接同一份名稱。
- **不能說**：
  - 其他頁面也缺少。
  - 因此可以被攻擊；缺少標頭不等於有漏洞。
  - 有的標頭就設定正確；只看有沒有，不看內容。
  - 目標一定沒送：格式不合、讀不懂的標頭行不會被計數，所以只寫「沒有看到」。
- **不能說（英文）**：
  - That other pages lack them too.
  - That an attack is therefore possible; a missing header is not a vulnerability.
  - That the headers that are there are set correctly; only their presence is looked at, not their content.
  - That the target certainly did not send them: header lines of a wrong form that cannot be read are not counted, so it only says "did not show".

### R6　名稱解析結果 / The answer to a name lookup
- **證據**：`dns.resolve`（dnsx）
- **成立條件**：
  - 有一筆 `records[]` 的 `host` 與所問的名稱相同（不分大小寫，忽略結尾的點），且 `a` 或 `aaaa` 非空。
  - `dropped_values` 與 `unparsable_lines` 都是 0。
  - 每個名稱一條；`{count}` 是相符紀錄中 `a` 與 `aaaa` 去重後的總數（修改）。
- **需要的欄位**：`derived_view.records[].host／a／aaaa`、`dropped_values`、`unparsable_lines`、`normalized_params.target／dns_server`
- **固定敘述**：
  - 中：「在 {time}，指定的名稱伺服器對 {host} 回了位址，共 {count} 個。位址列在引用區。」
  - 英：“At {time}, the specified name server answered for {host} with {count} address(es), quoted below.”
- **不能說**：
  - 位址屬於這個客戶，或在授權範圍內。
  - 其他名稱伺服器會給同樣的答案。
  - 這是一個弱點；它只是背景資料。
  - 沒有答案就代表名稱不存在。
- **不能說（英文）**：
  - That the addresses belong to this customer, or are within the authorized scope.
  - That another name server would answer the same.
  - That this is a weakness; it is background only.
  - That a name without an answer does not exist.

### R7　疑似秘密的位置 / Places that may hold a secret
- **證據**：`code.secrets`（gitleaks）
- **成立條件**：`scan_complete` 為 true，且 `finding_count` 大於 0。每個儲存庫一條，逐一列出 `notable_findings`。
- **需要的欄位**：`derived_view.scan_complete／finding_count／notable_findings[].rule_id／path／start_line／commit／omitted_findings／history_complete`
- **固定敘述**：
  - 中：「秘密掃描工具在這個儲存庫回報 {count} 個符合規則的位置。本報告不含任何秘密的內容。」
  - 英：“The secret scanner reported {count} place(s) in this repository that match its rules. This report contains no secret value.”
- **必附**：`omitted_findings` 大於 0 時，寫出有幾筆沒列出；`history_complete` 不是 true 時，寫「提交歷史不完整或不明」。
- **不能說**：
  - 那是真的秘密，或仍然有效。
  - 有人用過。
  - 沒列出的位置沒有秘密。
- **不能說（英文）**：
  - That it is a real secret, or that it is still valid.
  - That anyone has used it.
  - That places not listed hold no secret.

### R8　靜態掃描項目 / Items of the static scan
- **證據**：`code.scan`（semgrep）
- **成立條件**：`finding_count` 大於 0，且 `notable_findings` 非空。每個（儲存庫、`check_id`）一條，列出位置。
- **需要的欄位**：`derived_view.finding_count／notable_findings[].check_id／path／start_line／end_line／severity`、`evidence.ruleset_version`
- **固定敘述**：
  - 中：「靜態掃描工具依一條規則回報了 {count} 個位置。規則名稱、位置與工具自報的嚴重度列在引用區。」
  - 英：“The static scanner reported {count} location(s) for one rule. The rule's name, the locations and the severity the tool reported are quoted below.”
  - `{count}` 是這條規則在 `notable_findings` 裡的筆數；總數大於列出的筆數時，另寫明有幾筆沒列出。
- **不能說**：
  - 那是真的弱點，或可以被利用。
  - 工具自報的嚴重度就是本報告的嚴重度；本報告仍是 `not_rated`。
  - 沒有項目就代表程式沒問題。工具輸出讀不懂時，view 也會是 0 筆，兩者分不出來，所以 0 筆時不寫任何話，只在涵蓋範圍註明。
- **不能說（英文）**：
  - That it is a real weakness, or that it can be exploited.
  - That the severity the tool reported is this report's severity; this report still says `not_rated`.
  - That no items means the code is free of problems. When the tool's output cannot be read the view has 0 items too, and the two cannot be told apart; so with 0 items nothing is said here, and it is only noted in the coverage.
- **不引用**：程式碼片段；工具的 `message` 也不引用，因為它可能帶入原始碼內容。

---

## 2. 修補方向表

每條固定附標示：
- 中：「**來自規則表，不是證據。**」
- 英：“**From the rule table, not from evidence.**”

| 規則 | 中文 | English |
|---|---|---|
| R1 | 確認這個埠是否需要讓這個網路連線。不需要就停用該服務，或限制可以連線的來源。 | Confirm whether this port needs to be reachable from this network. If not, disable the service or restrict the sources that may connect. |
| R2 | 為這個服務提供 HTTPS，並讓 HTTP 要求改走 HTTPS。 | Offer this service over HTTPS and move HTTP requests to it. |
| R3 | 減少回應標頭中的產品與版本資訊。這只減少揭露，不能取代更新。 | Reduce the product and version information in response headers. This only limits disclosure; it does not replace updating. |
| R4 | 先向系統負責人確認元件與版本是否屬實，再依供應者的支援狀態維護。 | Confirm the component and its version with the system's owner first, then maintain it according to the supplier's support status. |
| R5 | 依網站的需要設定缺少的標頭，並先在測試環境確認不影響功能。 | Set the missing headers as the site needs, and check in a test environment first that nothing breaks. |
| R6 | 無 | None |
| R7 | 由負責人逐一確認。確認是真的秘密時，先撤銷並更換，再改由秘密管理方式提供；只從程式碼刪除不夠，因為提交歷史仍會保留。 | Have the owner check each place. If a secret is real, revoke and replace it first, then supply it through secret management; deleting it from the code is not enough, because the commit history keeps it. |
| R8 | 由熟悉這段程式的人逐項確認。成立的才修正，不成立的記錄理由。 | Have someone who knows the code check each item. Fix those that hold and record why the others do not. |

R6 寫「無」，因為名稱能解析是正常情況，沒有要修的東西。

## 3. 報告骨架的固定文字

| 名稱 | 中文 | English |
|---|---|---|
| `title` | 發現彙整報告 | Findings report |
| `generated_at` | 產生時間 | Made at |
| `rules_version` | 規則表版本 | Rule table |
| `how` | 讀取方式 | How it was read |
| `how_text` | 資料庫唯讀；未呼叫模型；未對目標發出任何要求 | Database read-only; no model called; no request sent to any target |
| `read_first` | 先看這裡 | Read this first |
| `counts` | 符合規則的項目：值得處理 {worth_handling} 條，背景觀察 {background} 條。分組來自規則表，不是嚴重度。 | Items that match a rule: {worth_handling} worth handling, {background} background. The groups come from the rule table and are not a severity. |
| `states` | 每一條都是 candidate，都沒有經過驗證；嚴重度一律 not_rated。本報告不判斷有沒有漏洞，也不判斷影響大小。 | Every item is a candidate and none has been verified; every severity is not_rated. This report does not judge whether there is a vulnerability, or how large an impact is. |
| `open_ends` | 被排除的證據 {excluded} 筆；等人核可的提案 {waiting} 個；沒有成功的執行 {failed} 次。只要其中一項不是 0，這份報告就不完整。 | Evidence excluded: {excluded}; proposals waiting for a person: {waiting}; runs that did not succeed: {failed}. If any of these is not 0, this report is incomplete. |
| `unlisted` | 沒有列出的東西，不代表安全。 | That something is not listed does not mean it is safe. |
| `no_findings` | 沒有符合規則的項目，不代表安全。 | No item matches a rule. That does not mean it is safe. |
| `zero` | 0 筆。 | 0 entries. |
| `number` | 編號 | No. |
| `observed` | 觀察到什麼 | What was observed |
| `target` | 目標 | Target |
| `asset` | 資產 | Asset |
| `in_appendix` | 見附錄 A | see Appendix A |
| `port` | 埠 | port |
| `worth_handling` | 值得處理 | Worth handling |
| `background` | 背景觀察 | Background |
| `status` | 狀態 candidate；未經驗證（not verified）；嚴重度未評定（not_rated）。 | Status: candidate. Not verified. Severity: not_rated. |
| `reported` | 目標或工具自報的值（未驗證）： | What the target or a tool reported (not verified): |
| `cannot_say` | 這一節的項目不能說明： | What the items of this section do not say: |
| `remediation` | 修補方向 | Direction for a repair |
| `from_table` | 來自規則表，不是證據。 | From the rule table, not from evidence. |
| `not_listed` | 另有 {n} 個位置沒有列出。 | {n} more place(s) are not listed. |
| `not_listed_all_rules` | 這次掃描的所有規則合計，另有 {n} 個位置沒有列出。 | Over all rules of this scan, {n} more location(s) are not listed. |
| `history_incomplete` | 提交歷史不完整或不明。 | The commit history is incomplete or unknown. |
| `relations` | 觀察到的暴露關係 | Exposure that was observed |
| `relations_text` | 這裡只並列同一台主機、同一個埠上觀察到的項目，不是已證實的攻擊路徑。 | Items seen on the same port of the same host are only put side by side here. This is not a proven attack path. |
| `excluded` | 排除的證據及原因 | Evidence excluded, and why |
| `excluded_text` | 以下證據沒有通過檢查，沒有用來支持任何一條。 | This evidence did not pass the checks and supports no item. |
| `waiting` | 待核可的提案 | Proposals waiting for approval |
| `waiting_text` | 以下提案在等人核可，尚未執行。 | These proposals wait for a person and have not been carried out. |
| `coverage` | 涵蓋範圍與限制 | Coverage and limits |
| `evidence` | 證據 | Evidence |
| `action` | 動作 | Action |
| `collected_at` | 收集時間 | Collected at |
| `code` | 原因碼 | Reason code |
| `meaning` | 意思 | Meaning |
| `runs` | 執行 | Runs |
| `succeeded` | 成功 | Succeeded |
| `failed` | 未成功 | Not succeeded |
| `used` | 支持了項目的證據 | Evidence that supports an item |
| `unused` | 採用但沒有支持項目的證據 | Evidence accepted that supports no item |
| `excluded_count` | 排除的證據 | Evidence excluded |
| `proposals` | 提案共 {total} 個：ALLOW {allow}、HUMAN_APPROVAL {human}、DENY {deny}、沒有決定 {undecided}。 | Proposals: {total}. ALLOW {allow}, HUMAN_APPROVAL {human}, DENY {deny}, undecided {undecided}. |
| `scans` | 埠掃描只涵蓋下面列出的範圍；其他主機與埠的狀態不明。 | The port scans cover only the ranges below; the state of other hosts and ports is unknown. |
| `no_scans` | 沒有採用任何埠掃描的證據；主機與埠的狀態不明。 | No evidence of a port scan was accepted; the state of hosts and ports is unknown. |
| `not_run` | 下列動作沒有採用任何證據，因此沒有這類結果： | No evidence of these actions was accepted, so there is no result of their kind: |
| `no_rule` | 沒有對應規則 | no matching rule |
| `cannot` | 本報告做不到的事 | What this report cannot do |
| `cannot_verify` | 不驗證任何一條，也沒有獨立的驗證者。 | It verifies no item, and there is no independent verifier. |
| `cannot_known` | 不比對已知漏洞；平台沒有漏洞資料來源。 | It compares nothing with known vulnerabilities; the platform has no source of vulnerability data. |
| `cannot_rate` | 不評定嚴重度、業務影響或可利用性。 | It rates no severity, business impact or exploitability. |
| `cannot_trust` | 目標自己寫的內容可能是假的；報告只引用，不採信。 | What a target writes about itself may be false; this report quotes it and does not rely on it. |
| `appendix_facts` | 附錄 A：系統事實 | Appendix A: facts of the system |
| `appendix_model` | 附錄 B：模型寫的文字 | Appendix B: what a model wrote |
| `appendix_model_text` | 以下文字由模型寫成，不可信；它沒有決定任何一條是否成立、嚴重度或排序。 | A model wrote this text; it is not to be trusted. It decided neither whether an item holds nor its severity nor its place. |

## 4. 原因碼的說明

| 原因碼 | 中文 | English |
|---|---|---|
| `run_not_found` | 找不到產生它的執行 | the run that made it is not found |
| `proposal_not_found` | 找不到對應的提案 | its proposal is not found |
| `capability_not_found` | 找不到執行時的授權憑證 | the capability of the run is not found |
| `another_engagement` | 與它相連的紀錄屬於另一個 engagement | a record it hangs on is of another engagement |
| `run_not_succeeded` | 執行沒有成功 | the run did not succeed |
| `capability_of_another_proposal` | 授權憑證屬於另一個提案 | the capability is of another proposal |
| `decision_not_allowed` | 政策決定不是允許 | the policy did not allow it |
| `approval_not_recorded` | 需要人核可，但找不到這個提案的核可 | a person had to approve, and no approval of it is found |
| `scope_object_not_found` | 找不到授權的範圍物件 | the scope object that authorized it is not found |
| `provenance_incomplete` | 來源紀錄不完整 | its provenance is not complete |
| `produced_edge_not_found` | 來源紀錄沒有「這次執行產生這筆證據」 | the provenance does not say that the run made it |
| `raw_file_not_found` | 找不到或讀不到原始檔 | the raw file is not there or cannot be read |
| `raw_sha256_differs` | 原始檔與紀錄的 sha256 不同 | the raw file's sha256 is not the recorded one |
| `audit_record_not_found` | 稽核紀錄裡沒有剛好一筆 | the audit log does not have exactly one record of it |
| `audit_sha256_differs` | 稽核紀錄的 sha256 不同 | the audit log's sha256 is another one |
| `not_marked_untrusted` | 內容沒有標明不可信 | its content is not marked as untrusted |
| `view_failed` | 工具輸出無法解讀 | the tool's output could not be read |
| `output_truncated` | 工具輸出被截斷，內容不完整 | the tool's output was cut and is not whole |
| `egress_proxy_answer` | 回應來自平台自己的代理，不是目標 | the platform's own proxy answered, not the target |
| `source_not_found` | 找不到它讀取的那一筆回應 | the response it read is not found |
| `source_is_not_web_get` | 它讀取的不是 web.get 的回應 | what it read is not a web.get response |
| `source_differs` | 它讀取的回應與紀錄的 sha256 不同 | the response it read has another sha256 |
| `source_excluded` | 它讀取的那一筆回應已被排除 | the response it read is itself excluded |
| `no_rule_for_action` | 規則表沒有讀取這種動作的規則 | no rule reads this action |
| `no_rule_held` | 沒有規則的條件成立 | the conditions of no rule hold |
| `port_not_attributable` | 掃描的是網段，無法判斷哪個埠屬於哪台主機 | a range was scanned; which host a port belongs to is not recorded |
| `zero_items_or_unreadable` | 0 筆；分不出是沒有項目，還是工具輸出讀不懂 | 0 items; no items and unreadable output cannot be told apart |
