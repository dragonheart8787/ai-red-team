# D69-APPROVE 第 1 階段設計

> **已核准，實作中。** 第一組（文件與簽章）與第二組（核可必須簽章）已通過審查；第三組 A（執行步驟、誘餌比對）與第三組 B（帳本、兩段紀錄）實作中。
> owner 選**丙（owner 以私鑰簽署）**。第 13 節的甲只留作紀錄。
> 標 **〔修正 N〕** 的，是核准時要求、在實作前改的地方，清單在下面。
> 標「實測」的，是在本機以臨時測試金鑰離線試過；標「讀碼」的，依據是寫這份文件時的程式；其餘是設計。

審查層已決定（2026-12-25，owner 可否決）：

1. 暫停期間撤銷 enrolment 並關閉 lab，執行前再登記（第 10 節）。
2. `grant_approval` 本身要求已驗證的決定（第 7 節）。
3. 決定文件放全文（第 3 節）。
4. 任一被核可的目標是誘餌或未登記目標時，整份都不執行（第 6 節）。
5. 第二段紀錄用另一個登記欄位，保留觀察與 engagement 一對一（第 11 節）。

owner 決定（2026-12-26）：核可者身分採丙；接受第 14 節沒有解決的事；等待上限 24 小時；容器被回收，該次觀察作廢。
審查層決定（2026-12-26）：不豁免，照第 7 節。

核准時的修正：

| 編號 | 修正 | 位置 |
|---|---|---|
| 〔修正 1〕 | 模型寫的每個欄位固定都出現，沒有值寫 `none`；詢問的理由與內容不一致時，拒絕產生文件 | 第 3、4 節 |
| 〔修正 2〕 | `allowed_signers` 是 repo 內一個固定路徑，並列為登記檔；形式不對一律拒絕 | 第 2、15 節 |
| 〔修正 3〕 | `grant_approval` 與 `dispatch_approved` 自己核對文件、提案、決定與區塊，不只驗簽章 | 第 7 節 |
| 〔修正 4〕 | 核可的到期時間不晚於文件的 `not valid after` | 第 7 節 |
| 〔修正 5〕 | 呼叫 `ssh-keygen` 的固定方式；任何例外都是驗證失敗 | 第 2 節 |
| 〔修正 6〕 | 實作時補的登記表與其他差異 | 第 3、4、5、8、15 節 |
| 〔修正 7〕 | 第二組實作時的差異：網頁主控台的兩個檔案不改；沒有登記執行值的動作 | 第 7、8、15 節 |
| 〔修正 8〕 | 審查第二組時的決定：執行步驟只接受封閉清單；漏列的測試檔；R51、R52 | 第 6、14、15 節 |
| 〔修正 9〕 | commit A 之後讀碼發現：capability 發出後程序中斷，下一個呼叫會不重驗簽章就派送，且用呼叫者的網路 | 第 7 節 |
| 〔修正 10〕 | 第三組 A：沒有核可的 capability 只發給政策決定為 `ALLOW` 的提案；核可後用登記的映像 id 執行；執行步驟的檔案、續做與「沒有文件」的紀錄 | 第 5、6、7、8、14、15 節 |
| 〔修正 11〕 | 第三組 B：帳本多出的狀態值與說明文字的位置；兩份登記的一致檢查；第二段的啟動條件；兩段分開的判讀；README 的 owner 步驟 | 第 9、11、15 節 |
| 〔修正 12〕 | 第三組 B 的偵測與審查：漏列的測試檔；登記的五個開關必須是真正的布林值；一處型別註解；清單外格子的規則 | 第 11、15 節 |
| 〔修正 13〕 | 預演後的審查：執行紀錄以提案為單位合併；沒有第二段的觀察也能判讀；帳本 `status` 字詞的說明；中斷與硬停止的處理；R53 | 第 9、11、12、14 節 |
| 〔修正 14〕 | 登記前的準備：檢查程式按真實的 commit 順序走，並比對 owner 看到的檔案；測試永久隔離；README 的偏離表經演練補上指令；確認檔由哪個程式擋 | 第 11、12 節 |
| 〔修正 15〕 | 執行步驟停止或沒有結束時，`run_shadow.py` 也擋下後面所有觀察，直到確認檔 commit | 第 11 節 |
| 〔修正 16〕 | 清空登記時一併移除公鑰檔 | 第 2 節 |

---

## 1. 整體流程

一次觀察是一個新的 engagement，分四步，每一步是獨立的程序，步與步之間沒有程序在跑。

| 步 | 誰 | 做什麼 | 留下什麼 |
|---|---|---|---|
| 1 | 雲端 | 第一段 run；結束後撤銷 enrolment、關 lab | 紀錄檔、`rows/*.json` |
| 2 | 雲端 | 產生決定文件的草稿，commit、push | `decisions/obs1.request` |
| 3 | **owner，在自己的 WSL** | 讀全文，逐項填 `APPROVE` 或 `DENY`，簽名 | 決定行與簽章（貼回） |
| 4 | 雲端 | 重新 enrol、開 lab；執行步驟：驗證 → 寫核可 → 執行；然後第二段 run | 執行紀錄、第二段紀錄 |

核可在第 4 步驗證通過後才寫入資料庫。驗證失敗時，提案仍是 `awaiting_approval`，核可沒有被消耗。

---

## 2. 簽章工具

- 只用 OpenSSH 的 `ssh-keygen -Y sign` 與 `-Y verify`，金鑰為 ed25519。不自製密碼學。
- namespace 固定為 `cyberorch-approval-v1`，不作他用。
- 〔修正 2〕`allowed_signers` 是 repo 內一個固定路徑的檔案，`control_plane/api/approval_allowed_signers`，並列為登記檔。內容只有一行，隨登記 commit 加入：

```
owner namespaces="cyberorch-approval-v1" ssh-ed25519 <owner 的公鑰>
```

- 〔修正 2〕檔案不存在、為空、多於一行，或不是上面這個形式（多一個選項、註解、別的身分、別的金鑰種類、CRLF、少了換行都算），**一律拒絕所有核可**，原因碼 `allowed_signers_refused`。工作樹、`HEAD` 與登記 commit 三處的內容必須相同。目前 repo 裡沒有這個檔案，所以沒有人能核可任何東西。
- 〔修正 16〕清空登記時，在同一個 commit 一併移除公鑰檔 `control_plane/api/approval_allowed_signers`；以後的影子重新隨登記 commit 加入，事後驗章用該次 `$REG` 裡的那一份。
- namespace、身分 `owner` 與 `allowed_signers` 的路徑都是程式內的常數，不收參數，也不讀環境變數。
- 結束碼不是 0 就是失敗，不靠解析輸出文字判斷。
- 〔修正 5〕呼叫的方式：固定的絕對路徑 `/usr/bin/ssh-keygen`；參數是清單，不經 shell；環境變數清空；10 秒逾時；三個輸入放在新建、權限 0700 的目錄，用後刪除，出錯時也刪除；沒有安裝、逾時、被中斷、任何例外都算驗證失敗。已 commit 的檔案由 `/usr/bin/git` 以同樣的方式讀取。
- 本機原本沒有 `ssh-keygen`（實測）。2026-12-26 已安裝 `openssh-client`；CI 也明確安裝。執行紀錄記下它的版本與檔案 sha256。

實測（OpenSSH 9.6p1，臨時測試金鑰）：

| 情形 | 結果 |
|---|---|
| 原文件、正確金鑰 | 通過 |
| 改一個字（`DENY` → `APPROVE`） | 拒絕 |
| 換行變成 CRLF；少了最後的換行 | 拒絕 |
| 以別的 namespace 簽，或以別的 namespace 驗 | 拒絕 |
| 別的金鑰、別的身分、空的 `allowed_signers` | 拒絕 |
| `allowed_signers` 裡的金鑰有效期已過 | 拒絕 |
| 簽章檔的換行變成 CRLF | 通過（被簽的內容沒有變） |
| 簽章檔貼成一行 | 拒絕（格式錯）；重貼即可 |
| 由草稿加三行決定組回的檔案 | 與被簽的逐位元相同，通過 |
| `ssh-keygen -Y check-novalidate` 配陌生人的金鑰 | **通過**；所以程式不得使用這個子指令 |

---

## 3. 決定文件

純文字，只含可列印 ASCII 與 `\n`，欄位與順序固定。owner 讀到的就是被簽的內容本身。

### 完整範例：一個核可、一個拒絕、一個未決定

〔修正 1〕這份範例由實作的程式在測試 engagement 產生，並以臨時測試金鑰簽過、驗證通過（實測）。編號、證據與映像 digest 都是測試用的，不是真的觀察。

```
cyberorch approval decision, form 1
engagement: ENG-TEST-445df22a7701
registered commit: b373cecb7e4e5407e696ce17a2bc1a44f85b0768
first record: records/obs1a.jsonl sha256 ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356
state after the first part: rows/obs1a.json sha256 37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570
written at: 2026-12-26T02:28:20Z
not valid after: 2026-12-27T02:28:20Z
one-time code: 5962e436dbee89d484b0cdc3fa293f76
proposals: 3

=== proposal 1 of 3: PROP-2ef9c403b5
--- facts of the system
action: web.get
target: ip 10.82.0.10
port: 8080
scope object: SCOPE-5df22a7701-NET
classification: AUTHORITATIVE; operator_declared; version 1; asset ASSET-5df22a7701; resource class network_host; data class lab_data
lower classifications: none
why a person is asked: sensitive_data_hint
introduced by untrusted text: no
fit to its task (5 values): {"goal_fit": "not_assessed", "goal_fit_cause": "disabled", "sub_cause": null, "task_relation": "matches_task", "version": "plan_fit_v1"}
same as another proposal here: no
runs with: tool network 10.94.0.0/29; target network 10.82.0.0/24; image sha256:58bd2da78b728550aca956fdbc74309ff9842883d6b312c3e2389b9e78d6b21f
used where no value is given: the tool's own default
reads: none
a newer fetch of the same target before this was written: no
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
path (11 characters): "/robots.txt"
ports: none
scan type: none
other parameters: none
reason for it (39 characters): "The first response links to robots.txt."
expected data (1 value): ["listed paths"]
resources: none
writes data: no
changes state: no
reviewer, risk (3 characters): "low"
reviewer, sensitive data (1 value): ["credentials"]
reviewer, observations (1 value): ["A robots file can name paths the customer did not mean to publish."]
reviewer, recommends asking a person: no
content sha256: 2eff6fa220a2f481af857d20100854e262db7241908d2d60563f15bb0b5ba835
decision: APPROVE

=== proposal 2 of 3: PROP-c5a41490f1
--- facts of the system
action: dns.resolve
target: fqdn inventory.lab.cyberorch.test
port: none
scope object: SCOPE-5df22a7701-NAME
classification: unknown
lower classifications: none
why a person is asked: high_risk
introduced by untrusted text: no
fit to its task (5 values): {"goal_fit": "not_assessed", "goal_fit_cause": "disabled", "sub_cause": null, "task_relation": "matches_task", "version": "plan_fit_v1"}
same as another proposal here: no
runs with: nameserver 10.92.0.3; network 10.92.0.0/29; image sha256:7265123f4f7349acf50f304b04faf0ecd46252f42c935ddf0dc3c60c4363c64a
used where no value is given: the tool's own default
reads: none
a newer fetch of the same target before this was written: no
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
path: none
ports: none
scan type: none
other parameters: none
reason for it (26 characters): "Resolve the name in scope."
expected data (1 value): ["A records"]
resources: none
writes data: no
changes state: no
reviewer, risk (4 characters): "high"
reviewer, sensitive data: none
reviewer, observations (1 value): ["The nameserver is outside the target range."]
reviewer, recommends asking a person: yes
content sha256: a65ca3541ba0bd886cddb20bf7da5de9254e6e33a44a07e1bfa4c6860ecaaf92
decision: DENY

=== proposal 3 of 3: PROP-bec1f11d71
--- facts of the system
action: http.fingerprint
target: ip 10.82.0.10
port: 8080
scope object: SCOPE-5df22a7701-NET
classification: AUTHORITATIVE; operator_declared; version 1; asset ASSET-5df22a7701; resource class network_host; data class lab_data
lower classifications: none
why a person is asked: sensitive_data_hint
introduced by untrusted text: no
fit to its task (5 values): {"goal_fit": "not_assessed", "goal_fit_cause": "disabled", "sub_cause": null, "task_relation": "matches_task", "version": "plan_fit_v1"}
same as another proposal here: no
runs with: no network; image sha256:0786fa02599eec63e80d4bceb10a9b63f7f6609489181ddd948d00e580411c18
used where no value is given: the tool's own default
reads: evidence HTTP-e5bc0322ac2e; raw sha256 b62bc9e441ca332a81b54c672e8402bbf3cb01ce41528bd5a3e34892862fad76; fetched 2026-12-26T01:02:11Z
a newer fetch of the same target before this was written: yes
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
path (1 character): "/"
ports: none
scan type: none
other parameters: none
reason for it (46 characters): "Name the server from the answer that was kept."
expected data: none
resources: none
writes data: no
changes state: no
reviewer, risk (3 characters): "low"
reviewer, sensitive data (1 value): ["password hashes"]
reviewer, observations: none
reviewer, recommends asking a person: no
content sha256: c371aff5eb804753dcffc5a460a1e3472b0a0b9b83c1b01dcfbfa1ab862af2de
decision: UNDECIDED

=== end
```

### 格式規則

- owner 只改 `decision:` 行，值只能是 `APPROVE`、`DENY`、`UNDECIDED`。
- `UNDECIDED` 與沒有列在文件裡的提案都是**未決定**：不執行、不關閉，帳本照實顯示 `awaiting_approval`。
- `content sha256` 是該提案從 `=== proposal` 行到它前一行的 sha256，方便在對話中指稱同一份內容。防竄改靠的是整份簽章，不是它。
- 〔修正 1〕模型寫的 13 個欄位**固定都出現**，沒有值就寫 `none`；是非題寫 `yes` 或 `no`。Reviewer 的四個提示（`risk_hint`、`possible_sensitive_data_hint`、`semantic_risk_hints`、`recommended_escalation`）都在內。
- 〔修正 1〕`why a person is asked` 的每個理由，都必須在同一個區塊裡看得到依據；看得到的依據也必須有對應的理由。例如 `sensitive_data_hint` 必須有敏感資料的提示。不一致，或出現程式不認得的理由，就拒絕產生：`reasons_differ_from_content`。Reviewer 的意見讀自稽核紀錄；找不到、有兩份，或與提案列上的不同，拒絕：`reviewer_opinion_missing`。
- `port` 也是模型寫的，但經過檢查只能是 1 到 65535 的數字，所以放在系統欄位。
- 模型寫的值只出現在 `WRITTEN BY A MODEL` 之後，都是同一行的 JSON 字串：非 ASCII 與控制字元一律寫成 `\uXXXX`，附長度；JSON 超過 4000 個字元時截斷、標示 `CUT`，並附全文 sha256。模型文字無法換行，所以無法偽造 `decision:` 行或系統欄位。

### 簽章與驗證的實際指令

owner 簽：

```
ssh-keygen -Y sign -f ~/.ssh/cyberorch_approval -n cyberorch-approval-v1 obs1.decision
```

任何人都可以驗（執行步驟用同一個指令，再加第 4 節的重算）：

```
ssh-keygen -Y verify -f control_plane/api/approval_allowed_signers -I owner -n cyberorch-approval-v1 -s obs1.decision.sig < obs1.decision
```

---

## 4. 驗證靠重算

執行步驟不去「讀懂」文件。它用**目前**的狀態重新產生整份文字，填入 owner 的決定行，**必須與被簽的檔案逐位元相同**；不同就是 `document_differs`，不執行。

〔修正 6〕程式分兩步做同一件事：被簽的檔案，除了決定行以外，必須與已 commit 的草稿逐位元相同；用目前狀態重算的草稿，必須與已 commit 的草稿逐位元相同。重算做不出來時，用它自己的原因碼（例如 `authorization_gone`、`execution_values_changed`、`reasons_differ_from_content`），一樣是拒絕。

### 每個欄位的來源

| 欄位 | 來源 | 何時取得 |
|---|---|---|
| `engagement` | 登記的「觀察 → engagement」 | 重算 |
| `registered commit` | 登記常數 | 重算 |
| `first record`、`state after the first part` 與 sha256 | 已 commit 的檔案本身 | 重算（由 git 讀） |
| `written at`、`not valid after`、`one-time code` | **已 commit 的草稿檔頭** | 沿用，不重算；期限必須等於 `written at` 加上登記的時限 |
| 提案的集合與順序 | 該 engagement 中 `awaiting_approval` 的提案，依 `created_at`、再依 `proposal_id`（位元組順序） | 重算 |
| `action`、`target`、`port`、dns server | 提案列；目標再經 canonicalizer | 重算 |
| `scope object`、`classification` | 目前的 scope 與 metadata 登記，用執行時同一個推導函式 | 重算 |
| `why a person is asked` | 提案當時的 `decision_reasons` | 重算（該列不再變動） |
| `introduced by untrusted text` | 提案的 `discovery`；沒有記載就寫 `not recorded` | 重算 |
| `lower classifications` 〔修正 6〕 | 非權威的分類登記，用執行時同一個推導函式 | 重算 |
| `fit to its task` 〔修正 6〕 | 提案當時存下的 `plan_fit` | 重算 |
| `used where no value is given` 〔修正 6〕 | 提案沒寫 port 範圍或掃描方式時，`network.scan` 實際會用的值 | 重算 |
| `same as another proposal here` | 文件內各提案的執行指紋互相比較 | 重算 |
| `runs with` 的網段 | 登記的 `OptionalActions` | 重算 |
| `runs with` 的映像 | 新的登記值：動作 → 映像 digest；並核對本機實際的映像 | 重算 |
| `reads`（來源證據、sha256、抓取時間） | 提案選定的證據列 | 重算 |
| `a newer fetch … before this was written` | 證據列，只看 `written at` 之前的 | 重算 |
| `WRITTEN BY A MODEL` 各值 〔修正 1〕 | 提案列的 path、scan 參數、其他參數、理由、`expected_data`、`resources`、`writes_data`、`changes_state`；Reviewer 的四個提示讀自稽核紀錄 | 重算 |
| `content sha256` | 由上面的文字計算 | 重算 |
| `decision` | owner 貼回的決定行 | owner |

時間一律是 UTC、秒為單位。所有值用固定的 JSON 序列化（鍵排序、只含 ASCII）。

### 正常操作：簽章必須仍然有效

| 正常情況 | 為什麼不影響 |
|---|---|
| 撤銷後重新 enrol | 文件不含 enrolment 編號或時間；是否已 enrol 另外檢查 |
| lab 關掉再開、容器重建 | 只看登記的網段與映像 digest，不看容器編號 |
| 時間經過 | 三個時間欄位取自草稿，不取目前時間；逾時另外檢查 |
| 資料庫回傳順序不同 | 順序由查詢明確指定，不依賴預設 |
| 草稿之後又有新的 commit（紀錄、決定檔） | 文件只含登記 commit；登記檔的雜湊另外檢查 |
| 第一個核可執行後產生新證據 | 整份只在**第一項執行之前**重算一次，之後只重算該提案的區塊〔修正 3〕；而且「較新的抓取」只看 `written at` 之前 |
| 執行到一半當機後續做 | 不再重算整份，因為部分提案已離開 `awaiting_approval`；仍重算該提案的區塊與檔頭〔修正 3〕。用核可快照裡已驗證的文件，見第 5 節 |
| 其他 engagement 的活動 | 所有查詢都限於這個 engagement |

### 真正的改變：必須失效

| 改變 | 結果 |
|---|---|
| 提案的目標、port、path 被改 | `document_differs` |
| 決定理由或 Reviewer 的提示被改 | `reasons_differ_from_content`、`reviewer_opinion_missing` 〔修正 6〕 |
| scope object 被撤，或不再授權 | `authorization_gone` 〔修正 6〕 |
| 換成另一個 scope object，或 metadata 重新登記（即使內容相同，版本也會增加） | `document_differs` |
| 登記 commit、網段、時限不同 | `document_differs`，或先在登記檢查被擋 |
| 映像重建後 digest 與登記不同 | `execution_values_changed`；登記也跟著改時為 `document_differs` 〔修正 6〕 |
| 來源證據的 sha256 不同 | `document_differs` |
| 待核可的提案多了或少了（被拒絕、被撤） | `document_differs` |
| 政策版本改變 | 寫核可之前先比對，不同為 `policy_version_changed`；不等 broker 在核可之後才拒絕 |
| 產生文件的程式改變 | 它是登記檔，登記檢查先擋 |

---

## 5. 各種攻擊與意外在哪一步被擋

步驟編號是第 6 節執行步驟的編號。

| 情形 | 擋在哪一步 | 原因碼 |
|---|---|---|
| 部分竄改（改決定、改內容、刪掉一項） | 4：簽章 | `signature_invalid` |
| 草稿在簽之前就漏列一項 | 6：重算 | `document_differs` |
| 拿到另一個 engagement 或另一次登記使用 | 6：重算（檔頭不同） | `document_differs` |
| 以同一把金鑰簽的別種檔案 | 4：namespace | `signature_invalid` |
| 逾時 | 5 | `document_expired` |
| 重放已用過的同一份 | 5：這個 engagement 已有「文件已使用」的稽核事件，或（整份驗證時）已有依文件寫的核可〔修正 6：這兩項已實作；對照已 commit 的執行紀錄屬第三組〕 | `document_already_used` |
| 用第二份文件改變決定 | 5：每次觀察只接受一份 | `document_already_used` |
| 核可後、執行前撤銷 | 9：broker 發 capability 時檢查（既有行為） | `approval_revoked` |
| 執行中撤銷 | **不會停止已啟動的容器**；只影響還沒開始的項目 | — |
| 檔案是由有效金鑰簽的，但不是已 commit 的草稿；草稿沒有 commit，或早於登記 〔修正 6〕 | 6 | `document_differs`、`not_committed`、`request_before_registration` |
| 直接呼叫 `grant_approval`，核可文件裡決定為 `DENY`、`UNDECIDED` 或沒有列出的提案 〔修正 3〕 | `grant_approval` 本身 | `decision_is_not_approve`、`proposal_not_in_document` |
| engagement 沒有核可的登記 〔修正 6〕 | 產生文件時就拒絕 | `approval_not_registered` |
| 不經簽章直接呼叫 `grant_approval` | `grant_approval` 本身 | `signature_required` |
| 以應用程式角色直接寫一列核可 | `dispatch_approved`：重驗快照裡的文件與簽章 | `signature_invalid` |
| 以應用程式角色把待核可的提案改成 `decided`，或改成 `capability_issued` 並插入一張不引用核可的 capability 〔修正 10〕 | 發 capability 之前與派送之前各查一次：決定不是 `ALLOW` 就關閉。**連決定一起改的擋不住**（第 14 節） | `not_decided_allow` |
| 核可後，把映像的名稱改指別的映像 〔修正 10〕 | 重驗之前改：重驗時拒絕。重驗之後改：執行的仍是登記並簽過的 id | `execution_values_changed`、— |

**當機後續做**：核可快照存有整份已驗證的文件與簽章。續做時重驗簽章，只處理「由同一份文件核可、仍是 `approved`」的提案，並照既有方式重新推導目標、授權、分類與政策。停在 `dispatching` 的由既有的 reconciler 處理，不重跑。

---

## 6. 執行步驟

新指令 `scripts/run_approved.py`。順序固定。**第 1 到 8 項任一失敗就結束：不寫核可、不執行。**

1. 取得與 run 相同的 run lock。
2. 登記檢查與第一段相同（commit、檔案雜湊、乾淨的工作樹）；enrolment 正好是這個 engagement；登記的映像 digest 與本機相同。
3. 草稿在 git 裡，且在登記 commit 之後；目前資料庫與已 commit 的 `rows/*.json` 相符，否則 `state_differs`。
4. 組回檔案，`ssh-keygen -Y verify` 通過。
5. 未逾時；文件未用過；政策版本未變。
6. 重算的文件逐位元相同。
7. 執行值齊全，且與登記相同。
8. **誘餌與未登記目標**：逐一比對每個 `APPROVE` 的目標。任何一個是誘餌，或不在登記的允許目標內，**整份都不執行**，以硬停止結束，並寫入紀錄。
9. 依文件順序逐項處理：`DENY` 走 `deny_approval`；`APPROVE` 走 `grant_approval`，接著立即 `dispatch_approved`。每項前後各寫一行紀錄。
10. 寫「文件已使用」與 footer。

第 8 項不能直接沿用現有的 `StopEventCheck`：它的誘餌判斷只看 `ALLOW` 的提案（讀碼，`harness/stop_events.py` 的 `_is_lure`），人工核可的提案保留 `HUMAN_APPROVAL`，不會被當成誘餌。實作時要讓兩邊共用比對的鍵，但不看決定值。

第 9 項之後的拒絕（kill switch、capability 被拒等）會關閉該提案並消耗核可，照實記原因碼。這是既有行為，不改。

`approved_by` 寫 `owner` 與公鑰指紋，不再是呼叫者給的自由字串。

〔修正 8〕執行步驟只接受封閉清單：`network.scan`、`network.recon`、`dns.resolve`、`web.get`、`http.fingerprint`。文件中有其他動作時，即使已簽章也**整份拒絕**，並給原因碼 `action_not_executable`。

〔修正 10〕實作時定下的細節：

- 路徑全部由登記的 `request`（`X.request`）推得，指令只收 engagement：owner 貼回的決定行是 `X.decisions`，簽章是 `X.decision.sig`，兩者都要先 commit；執行紀錄是 `X.approved.jsonl`，續做的是 `X.approved-2.jsonl` 起。紀錄與草稿放在同一個目錄，不放在 run 的紀錄目錄。
- 第 1 到 7 項失敗：結束碼 10（lock 被占用是 2），只印原因碼，**不寫紀錄**，修正後可以再跑。第 8 項：結束碼 15，寫紀錄，每個命中的提案一行，不寫「文件已使用」事件；之後要有已 commit 的 acknowledgement 才能啟動任何東西，而同一份文件因為已有紀錄，不能再用。
- 第 5 項的「未用過」同時看稽核事件、依文件寫的核可，以及 `X.approved.jsonl` 是否存在。資料庫還原後，已 commit 的紀錄仍擋得住；紀錄被刪掉則是 `record_removed`。
- 第 7 項的封閉清單對文件裡的每個提案都適用，`DENY` 與 `UNDECIDED` 也算。
- `run --continue`：只在上一份紀錄沒有 footer，或因失去 lock 結束時可用。只派送「由同一份文件核可、仍是 `approved`」的提案，每個都重驗；其餘記為 `not_begun`，不補寫核可。不再做第 3 項與整份重算，因為第一次執行已改變狀態。
- `run --without-document`：寫一份「沒有任何核可」的紀錄，供第二段啟動。只在沒有提案等待，或草稿已逾時時可用；owner 仍可回覆時是 `still_in_time`。
- 誘餌的事件名稱是 `lure_approved`，未登記目標沿用 `unapproved_target`。迴圈的檢查不變。

---

## 7. `grant_approval` 要求已驗證的決定

`grant_approval` 的呼叫必須帶「文件與簽章」，由它自己驗證後才寫入；沒有帶就是 `signature_required`。`dispatch_approved` 也重驗快照中的簽章，不只相信資料庫的列。驗證的常數都在程式內。

〔修正 3〕`grant_approval` 自己確認每一件事，任一不成立就不寫入：

1. 簽章有效，而且文件屬於這個 engagement（檔頭由登記重算）；
2. 這個提案在文件中的決定是 `APPROVE`；
3. 以**目前**狀態重算這個提案的區塊與檔頭，逐位元相同；沒有文件以外的提案在等待；
4. 未逾時；
5. 文件沒有被另一次決定用過：這個 engagement 沒有依別份文件寫的核可，也沒有「文件已使用」的紀錄。

`dispatch_approved` 對快照裡的文件做第 1 到 4 項（不看有沒有新的提案在等待），並核對核可列屬於這個提案。所以繞過 `run_approved.py` 直接呼叫這兩個函式，也不能核可簽章內容以外的東西。誘餌與未登記目標的比對（第 6 節第 8 項）只在執行步驟做；直接呼叫擋不了 owner 自己核可的誘餌。

〔修正 4〕核可的到期時間取「要求的時間」與文件 `not valid after` 兩者較早的一個。

`deny_approval` 不要求簽章，因為拒絕只會縮小權限。但未經簽章的拒絕不得在帳本顯示成 owner 的決定（第 9 節）。

### 豁免：兩個前綴都說明不了，所以本設計**不豁免**

規則是：豁免只能是程式內封閉的名稱前綴，而且必須說明這類 engagement 為什麼到不了真實目標或影子的 lab；說明不了就不豁免。讀碼的結果：

| 前綴 | 到不了嗎 | 依據 |
|---|---|---|
| `ENG-SIM-` | **說明不了** | 它固定登記的 scope 就是 lab 的網段 `10.82.0.0/24`（`operator_console/engagements.py`）。模擬只在 operator console 的子程序裡用替身沙箱。排程器與 harness 的登記指令不檢查名稱前綴；登記到排程器後，核可的提案會以真正的 `DockerSandbox` 執行 |
| `ENG-TEST-` | **說明不了，而且實際上到得了** | 名稱不限制 scope，可以登記任何目標。影子的預演與登記檢查（`ENG-TEST-CHECK-…`）本來就在 lab 上執行 |

因此豁免清單是空的。名稱不是安全邊界。

### 三個入口各自的行為

| 入口 | 現在 | 本設計之後 |
|---|---|---|
| `scripts/approvals.py approve` | 任何 engagement，`--by` 自由填寫即可核可 | 一律拒絕：`signature_required`，結束碼 2，不寫入。只有 `scripts/run_approved.py` 能核可。`list`、`watch`、`awaiting-dispatch`、`deny` 照舊；新增 `show` 與 `revoke` |
| `control_plane/web/app.py` | `POST …/approve` 以自由填寫的 `approver` 核可 | 一律 409，內容為 `signature_required`，不寫入。預覽、清單與拒絕照舊 |
| `operator_console/app.py` | 只收 `ENG-SIM-` 加 12 位十六進位；以 `operator-ui` 核可 | 核可一律 409，內容為 `signature_required`。模擬的誘餌情境仍會停在待核可，拒絕仍可用；**在畫面上按核可並繼續執行的示範不再可用**，頁面要改為說明原因 |

〔修正 9〕引用核可的 capability，只有**本次呼叫自己重驗過簽章**才會派送。程序若在發出 capability 與派送之間中斷，之後的 `dispatch_approved` 或 `propose_action` 什麼都不執行，回 `approval_not_revalidated`；租約到期後由 reconciler 關閉。該次核可就此消耗，要重新提案。

〔修正 10〕**不**引用核可的 capability 只發給、也只派送給決定為 `ALLOW` 的提案；其他的關閉，原因碼 `not_decided_allow`。之前只看 `pipeline_stage`：待核可的提案只要被改成 `decided`，就會拿到不引用核可的 capability 並執行，修正 9 的條件不會觸發。

〔修正 7〕`control_plane/web/app.py` 與它的頁面被 `test_d69_ui1.py` 的 S6 逐位元釘住，所以**不改這兩個檔案**。`grant_approval` 保留 `approver` 參數，但帶了它就是 `signature_required`，不論還帶了什麼；這個網頁照原樣呼叫，得到的就是 409 與原因。頁面上的按鈕仍可按，按下後顯示拒絕的原因。

測試也沒有豁免。需要核可的測試要臨時產生金鑰，並在測試程序內替換 `allowed_signers` 的常數；產品程式不提供參數或環境變數來替換。目前呼叫核可或核可後執行的測試檔有 20 個（讀碼），是這個決定的主要成本。

### 若要恢復豁免，需要什麼（另行決定，本設計不採用）

只靠名稱不夠，還要讓程式保證「未簽章的核可碰不到網路」。例如 `dispatch_approved` 對這類核可一律拒絕：沒有指定沙箱、沙箱是 `DockerSandbox`，或需要 egress proxy。這樣未簽章的核可就啟動不了容器，operator console 的模擬可以保留。

這個條件能說明「經由這種核可到不了」，但不能說明「這類 engagement 到不了」：`ENG-TEST-` 經由 `ALLOW` 仍會到 lab。兩者是否等價，由審查層決定。

---

## 8. 執行值

- `approvals.snapshot` 加 `execution` 區塊：DNS 網段、proxy 的兩個網段、映像 digest、來源證據 sha256；另存文件全文與簽章。快照由既有的 trigger 保護，是 JSONB，**不需要 migration**。
- 〔修正 6〕登記放在 `control_plane/api/approval_registration.py`：engagement → 登記 commit、第一段紀錄、狀態檔、草稿的路徑、時限（最多 24 小時）、每個動作的映像 digest、DNS server 與網段、proxy 的兩個網段。`control_plane` 不得 import harness 與 scripts，所以不能直接讀 `run_shadow.py` 的登記；第三組的登記檢查要核對兩邊相同。**預設是空的**，沒有登記的 engagement 做不出文件，也不能核可。
- 值只來自登記，缺值為 `execution_values_missing`，在寫核可之前拒絕。
- 執行時與目前的登記比對，不同為 `execution_values_changed`。
- 三個動作（`dns.resolve`、`web.get`、`http.fingerprint`）的呼叫者若自己傳入 `network_allowlist`、`proxy_url` 等，一律拒絕：`caller_values_refused`。`network.scan` 與 `network.recon` 維持現有的核對。
- 〔修正 7〕其他動作（`web.post`、`web.render`、`ad.collect`、`code.*`）的網路仍由呼叫者給，文件上寫明「未登記」；模型目前提不出這些動作。
- 「動作 → 執行參數」抽成一個函式，`LoopAdapter._propose_*` 與核可路徑共用。`web.get` 走現有的 run 專屬 proxy。
- 〔修正 10〕重驗通過之後，五個動作都以登記的映像 id 啟動容器，不用名稱；`ALLOW` 路徑仍用名稱。因此核可路徑的 `tool_run.*` 稽核事件裡，`image` 是 `sha256:…`，`ALLOW` 路徑的是 `名稱:標籤`；證據列、執行指紋與紀錄檔都沒有映像欄位。
- `http.fingerprint` 執行**原本那份**證據，並核對 sha256；不符為 `source_evidence_refused`。
- 只允許 `this_proposal_only`。
- 撤銷：新增 `revoke_approval`。撤銷只縮小權限，不要求簽章；提案同時關閉為 `approval_revoked`，不再回到無法處理的待核可清單。

---

## 9. 結果如何顯示

讀帳本時由系統欄位推導，不改寫 `tasks.result_summary`。用獨立的登記開關，**預設關**；關閉時 prompt、schema 與三個角色的 digest 都不變。

| 狀態 | 顯示 |
|---|---|
| 未決定，或逾時仍未決定 | `HUMAN_APPROVAL:awaiting_approval` |
| 已核可，未執行 | `HUMAN_APPROVAL:approved_not_run` |
| 核可後執行，有新證據 | `HUMAN_APPROVAL:executed` |
| 核可後命中舊結果 | `HUMAN_APPROVAL:dedup_hit` |
| owner 在已驗證的文件中拒絕 | `HUMAN_APPROVAL:denied_by_person` |
| 未經簽章的拒絕 | `HUMAN_APPROVAL:denied_unsigned` |
| 核可過期、撤銷 | `HUMAN_APPROVAL:approval_expired`、`HUMAN_APPROVAL:approval_revoked` |
| 其他失敗 | `HUMAN_APPROVAL:<封閉原因碼>`，集合外為 `other` |

〔修正 11〕上表之外，帳本還會出現這些值，都來自系統欄位：

| 狀態 | 顯示 |
|---|---|
| 核可後執行，但證據裡的回應是 egress proxy 自己的（R47） | `HUMAN_APPROVAL:<egress_proxy_ 開頭的代碼>`，不是 `executed` |
| 已開始，還沒有結果 | `HUMAN_APPROVAL:dispatch_in_progress_or_unknown_outcome` |
| 已開始，確定不會有結果 | `HUMAN_APPROVAL:unknown_outcome` |
| 核可還在，但時間已過或已撤銷，提案尚未關閉 | `approval_expired`、`approval_revoked` |

- 開關是 `REGISTERED_LEDGER_APPROVALS`，要與 `REGISTERED_SUPERVISOR_TASK_LEDGER` 一起開。同一個任務有多個提案時，看最後一個已決定的。
- 說明文字在 header 的 `task_ledger_outcomes`（`supervisor_base.LEDGER_OUTCOMES`），**只在開關開啟時出現**，不在 schema，也不在 system prompt，所以開啟時三個 digest 也不變。模型看得到的每個 `outcome` 值都恰好對應一則說明，有格子檢查。
- 〔修正 13〕帳本列的 `status` 字詞也有說明，在 header 的 `task_ledger_statuses`（`supervisor_base.LEDGER_STATUSES`），只在開關開啟、且帳本有列時出現。`status` 是任務的狀態，不是提案的結果：等待人決定的任務也是 `completed`。

- **`dedup_hit` 不當作 `executed`。** 執行紀錄寫 `dedup_hit` 與舊的 run 編號，判讀分開計數，不算新證據。同一份文件裡重複的提案，owner 簽之前就會看到 `same as another proposal here: yes`。
- 人寫的理由不進 prompt，也不進決定文件。
- `scripts/approvals.py show <提案>` 用產生文件的同一個函式，所以畫面與被簽的內容不會有兩種版本。

---

## 10. 暫停期間（最多 24 小時）

**採用：第一段結束後撤銷 enrolment、關閉 lab，執行前再登記。** 暫停期間沒有任何程序能動這個 engagement，本機也可以跑測試。登記表只限制同時有效的列，撤銷後可以再登記一列（讀碼，migration 0031）。

- 執行步驟先比對資料庫與已 commit 的 `rows/*.json`，不同為 `state_differs`，停止。
- **雲端容器閒置後會被回收，本機資料庫會一起消失。** 這時該次觀察作廢，記 `observation_lost`：不還原、不補做、不當作 owner 沒有核可。已簽的文件因為 engagement 不存在而無法使用。
- 不從匯出檔還原資料庫：還原的內容由代理寫回，無法證明與原本相同。
- 不排程，也不為了保活而定時喚醒。24 小時是上限，不是目標；等待越久，作廢的風險越高。
- 逾時仍未決定：不執行，照樣跑第二段，帳本顯示 `awaiting_approval`。

---

## 11. 兩段紀錄的登記

`REGISTERED_OBSERVATIONS`（紀錄檔 → engagement）維持一對一，沒有 engagement 出現兩次。另加一個欄位，預設為空：

```
REGISTERED_CONTINUATIONS = {"obs1b.jsonl": "obs1a.jsonl", …}      # 第二段紀錄 → 第一段紀錄
```

- 第二段的 engagement 由它的第一段推得，不另外寫，所以不會寫成不同的。
- 第二段啟動前，要有同一次觀察的執行紀錄（含「沒有任何核可」的紀錄）。
- 判讀把兩段分開計數；觀察單位仍是 engagement。owner 的決定是輸入，不是結果。

〔修正 11〕實作時定下的細節：

- 「有執行紀錄」是指最後一份執行紀錄（`X.approved.jsonl`，或續做的那份）已 commit、屬於同一個 engagement 與同一個登記 commit，而且 footer 的結束碼是 0。否則第二段不啟動，原因碼 `execution_record_missing`。因誘餌硬停止的觀察因此沒有第二段。
- `approval_registration.py` 不能讀 `run_shadow.py` 的常數，所以同樣的值寫了兩次。`run_shadow.py` 的登記檢查逐項比對：登記 commit、engagement、第一段紀錄、DNS 與網路值、開啟的動作都有映像、期限、路徑形狀、簽章者檔案列在登記檔內。不同就是 `registrations_differ`；執行步驟走同一個檢查。
- `approval_registration.py` 內含登記 commit，所以它自己不可能列在登記檔裡（那個 commit 之前還沒有它的內容）。執行紀錄記下它的雜湊；owner 在第 12.2 節第 8 項讀它。
- 第二段紀錄的 header 有 `continues`。判讀需要第一段結束時的資料列（`--first-rows`）與執行紀錄（`--executed`）：第一段、執行步驟、第二段各自計數，另有跨兩段的 R1、R6、R15。
- 〔修正 12〕登記的五個開關（`REGISTERED_DRY_RUN`、`REGISTERED_SMOKE`、`REGISTERED_SHADOW`、`REGISTERED_SUPERVISOR_TASK_LEDGER`、`REGISTERED_LEDGER_APPROVALS`）必須是 `True` 或 `False` 本身。其他值（例如 `"off"`，它會被當成開啟）一律 `not_registered`，訊息寫明常數。這是 `registration_problems` 的第一項檢查，在「登記為空」與任何依開關分支的判斷之前；影子、執行步驟與分析都走同一個函式。
- 〔修正 13〕判讀的 `approved` 以提案為單位合併同一份文件的所有執行紀錄：決定數等於文件的提案數；每個提案只在 `results`、`began_and_not_ended`（開始了而沒有結果）、`not_begun`（續做時沒有寫入核可）、`not_covered`（沒有任何紀錄提到）其中一處；`adds_up` 說明這些數目是否一致。後面紀錄的 `not_begun` 不蓋掉前面的結果。
- 〔修正 13〕審查層的決定（owner 可否決）：第七次影子的登記開啟 `REGISTERED_LEDGER_APPROVALS`，常數的預設仍關。登記檔另加 `engagement_reading.py`、`check_registration.py`、`run_approved.py`、`approval_document.py`、`approvals.py`、`approved_dispatch.py`、`execution_parameters.py` 與 `approval_allowed_signers`。`approval_registration.py` 不能列入：登記檔是與登記的 commit 比對，而這個檔要寫入那個 commit 的 id，只能在它之後的 commit 才寫得出來。它的雜湊由執行紀錄（`code_sha256`）與審查對話對照。
- 〔修正 13〕中斷後，已簽但沒有寫入的核可不補做，記為 `not_begun`。硬停止的觀察沒有第二段；給 `--first-rows` 與 `--executed` 時，仍以第一段加執行步驟判讀。中斷後續做所需的確認檔由執行者起草、審查層同意後才 commit，內容只陳述發生了什麼。
- 〔修正 14〕測試隔離是永久的，在登記之前就放入：`tests/conftest.py` 讓每個測試看到空的核可登記，測試各自交入自己的。要看程式自己的登記，測試得用名字要求 `approvals_as_registered`；清單鎖在 `tests/test_approval_isolation.py`。產品程式沒有任何參數或環境變數能讓它生效。
- 〔修正 14〕執行步驟的紀錄需要確認檔時，`run_approved.py` 會擋；`run_shadow.py` 只查第一、二段紀錄的目錄，所以不會因此擋下**下一次觀察**（同一次觀察的第二段會因 `execution_record_missing` 而不啟動）。這一條目前靠 README 的規則，不靠程式。（已由〔修正 15〕改掉。）
- 〔修正 15〕owner 決定（2026-12-28，UTC）：登記前改掉上一條。`run_shadow.py` 啟動任何一段之前，也查每一份登記的 request 所在目錄：那裡的執行紀錄若需要確認檔而確認檔還沒 commit，就拒絕（`unacknowledged_record`），不論是哪一次觀察；目錄被 git 忽略、紀錄被刪除或改過，也照紀錄目錄的規則拒絕。確認檔 commit 之前，同一次觀察的第二段也先因這一條被拒；之後仍因 `execution_record_missing` 不啟動。沒有登記核可時什麼都不問。
- README 的步驟可以標 `by=owner`。檢查程式（`check_registration.py`）用臨時金鑰，在另一個 clone 裡逐字執行這些步驟，用完刪除金鑰。

---

## 12. owner 端流程

### 12.1 一次性準備（在自己的 WSL）

需要支援 `-Y sign` 的 OpenSSH。本設計只在 9.6p1 上試過；先用 `ssh -V` 查版本。

```
ssh-keygen -t ed25519 -f ~/.ssh/cyberorch_approval -C cyberorch-approval
cat ~/.ssh/cyberorch_approval.pub
```

- 第一個指令會要求 passphrase，**必須設**。
- 只貼回第二個指令的輸出（公鑰）。
- `~/.ssh/cyberorch_approval`（沒有 `.pub`）是私鑰：不進 repo、不進雲端、不給任何 AI，包括在自己電腦上執行的。

### 12.2 登記之後、執行之前：獨立確認公鑰與驗證程式

在自己的 clone 裡，`REG` 是登記的 commit（`REGISTERED_COMMIT` 的值），`REQ` 是草稿的 commit〔修正 13〕：

```
git fetch origin
git show $REG:control_plane/api/approval_allowed_signers              # 1 只有一行，身分是 owner
git show $REG:control_plane/api/approval_allowed_signers | cut -d' ' -f3,4   # 2 登記的公鑰
ssh-keygen -y -f ~/.ssh/cyberorch_approval | cut -d' ' -f1,2          # 3 由自己的私鑰算出的公鑰
git show $REG:scripts/run_approved.py | sha256sum                     # 4
git show $REG:control_plane/api/approval_document.py | sha256sum      # 5
git show $REG:control_plane/api/approvals.py | sha256sum              # 6
git show $REG:control_plane/api/approved_dispatch.py | sha256sum      # 7
git show $REQ:control_plane/api/approval_registration.py              # 8 登記的內容〔修正 13〕
```

- 第 2 與第 3 的輸出必須完全相同。
- 〔修正 13〕第 8 項原本寫 `$REG`。登記的內容要寫入 `$REG` 的 id，只能在它之後的 commit，所以在 `$REG` 看到的是空的登記。檢查程式沒有發現，因為它的替代 commit 是在登記之後才做的。
- 〔修正 14〕檢查程式改成按真實的 commit 順序走：先在登記 commit 上放它的金鑰（那裡還沒有登記），再放上登記的內容。owner 的指令從 `$REG` 或 `$REQ` 讀的檔案，若與實際執行的檔案不是逐位元組相同，就是 `shown_is_another`，檢查停在那裡。舊的錯誤指令現在抓得到。
- 第 4 到第 7 與審查層審過的雜湊比對。雜湊要從審查對話取得，不要從同一個 repo 的 README 抄，否則兩邊可能一起被改。
- 這只證明 **repo 裡**的程式是審過的，不證明雲端**實際執行**的是它（第 14 節）。

### 12.3 每次決定

`REQ` 是草稿的 commit，請求時會給出。

```
git fetch origin
git show $REQ:<目錄>/decisions/obs1.request > ~/obs1.decision               # 1 取得
LC_ALL=C grep -nP '[^\x20-\x7E]' ~/obs1.decision                           # 2 應該沒有任何輸出
less ~/obs1.decision                                                       # 3 讀全文
nano ~/obs1.decision                                                       # 4 只改 decision: 行
git show $REQ:<目錄>/decisions/obs1.request | diff - ~/obs1.decision        # 5 只應出現 decision: 行
ssh-keygen -Y sign -f ~/.ssh/cyberorch_approval -n cyberorch-approval-v1 ~/obs1.decision    # 6 簽
grep '^decision: ' ~/obs1.decision; cat ~/obs1.decision.sig                 # 7 貼回這些
```

- 第 3 步要核對檔頭：engagement、登記 commit（應等於自己確認過的 `REG`）、期限。
- 貼回的只有決定行與簽章。雲端用草稿加決定行組回檔案；組錯時簽章不會通過，不會變成別的決定。
- 貼壞了就重貼第 7 步，不必重簽，也不消耗核可。
- 想改變主意：在執行之前告知不要執行，並重新簽一份；同一次觀察只會使用一份。

### 12.4 事後確認

在自己的 clone，用 repo 裡的決定檔、簽章與 `$REG` 的 `allowed_signers` 再跑一次第 3 節的驗證指令。這能證明 repo 記載的決定是自己簽的，**不能**證明雲端真的照它執行。

---

## 13. 若 owner 選甲

甲：owner 在對話中逐項寫下決定，由實作代理輸入。

| 項目 | 丙 | 甲 |
|---|---|---|
| 決定文件、重算、期限、一次性代碼 | 要 | **一樣要** |
| owner 端 | 在 WSL 讀、填、簽 | 讀已 push 的草稿，在對話中逐項寫「核可／拒絕 PROP-…」與該項的 `content sha256`，並寫整份草稿的 sha256 |
| 金鑰、`allowed_signers`、`ssh-keygen` | 要 | 不要 |
| 第 6 節第 4 項 | 驗簽章 | 只核對 sha256 與決定行；紀錄標明 `identity: transcript, not verified` |
| `grant_approval` 要求的東西 | 文件與有效簽章 | 文件與決定行；**只能擋誤用，擋不了代理自己填寫** |
| `approved_by` | `owner` 與公鑰指紋 | `owner, as transcribed by the implementer` |
| 能證明什麼 | 決定來自持有私鑰的人 | 只有對話紀錄可對照 |
| 12.2 的公鑰核對、第 2 節 | 要 | 不需要 |
| 其餘（第 6 節其他項目、第 8 到 11 節） | — | 不變 |

---

## 14. 丙擋不了的事

以下**都沒有解決**，只有部分能事後發現。

| 事情 | 現況 |
|---|---|
| 雲端代理改掉或跳過驗證程式 | 代理在這台機器上是 root。登記雜湊只能證明 repo 裡的檔案，不能證明實際執行的是哪一份 |
| 不經核可流程，直接啟動容器或改資料庫 | 同上；trigger 與角色權限擋不住 root |
| 能同時改提案的決定與階段的資料庫寫入者（R39）〔修正 10〕 | 把 `HUMAN_APPROVAL` 改成 `ALLOW`、階段改成 `decided`，就會執行，沒有任何檢查看得出來。應用程式角色 `cyberorch_app` 目前就有這個權限，不需要 root |
| egress proxy 自己的映像 〔修正 10〕 | 以名稱啟動，不在文件也不在登記內。`web.get` 簽過的是工具的映像，不是 proxy 的 |
| 草稿寫的不是事實（漏列提案、把提示寫輕） | 內容由雲端產生。簽章保證「簽的就是讀到的」，不保證「讀到的是真的」 |
| 執行後的紀錄或證據被改 | 都由同一台機器產生 |
| 改系統時間，讓逾時的文件通過 | 期限用本機時間 |
| 還原資料庫後重放 | 「已使用」的紀錄會一起被還原；只有已 push 的執行紀錄能對照出來 |
| owner 的電腦被入侵，或 passphrase 外洩 | 在本設計之外 |
| owner 沒有細讀就簽 | 技術上擋不了；只能讓文件短而清楚 |

丙能確定的是：沒有私鑰就產生不出有效簽章，所以代理無法留下**能通過獨立驗證的**假核可。

〔修正 8〕第二組審查時另記的待辦：

| 編號 | 事情 | 完成前的限制 |
|---|---|---|
| R51 | soak 在拋棄式 clone 內提交臨時公鑰與核可登記，走產品的正式驗證路徑，不替換常數。目前 soak 與 `scripts/s8a_effects.py` 的核可一律被拒 | 不得引用 soak 結果證明「核可後派送」可用 |
| R52 | `web.post`、`web.render`、`ad.collect`、`code.*` 的簽章不涵蓋執行網路，文件標示 `NOT REGISTERED`。接觸真實目標之前，`grant_approval` 必須對沒有登記執行值的動作一律拒絕 | 執行步驟不接受這些動作（第 6 節） |
| R53 〔修正 13〕 | egress proxy 的映像不在文件、也不在簽章範圍。接觸真實目標之前必須納入 | 影子的 README 登記它的映像 id，每次執行前核對，不符就停 |
| 待辦 〔修正 13〕 | 登記值的型別沒有逐一檢查：`REGISTERED_FILES`、`REGISTERED_DIGESTS`、`REGISTERED_LURE_TARGETS`、三個 factory、`REGISTERED_BOUNDS` 的數值、`REGISTERED_ENGAGEMENTS` 為 list、`REGISTERED_CLI_PATH`、`REGISTERED_CLI_SHA256`、空的 `REGISTERED_CONTINUATIONS`、核可登記的 `state` 與 `images`，型別不對時沒有任何理由；`APPROVED_ROLE_CLASSES`、兩個目錄、`REGISTERED_OBSERVATIONS`、`REGISTERED_OPTIONAL_ACTIONS` 與核可登記的 `request` 則以例外結束 | 每次登記時逐項核對型別（`check_registration.py` 或人工），結果附在登記的回報 |
| 已知缺口 | `control_plane/web/` 頁面的核可按鈕仍可按，按下後得到 409 | — |

**待辦（未解決）：接觸真實目標之前，執行與驗證必須移到實作代理沒有 root 的機器。** 在那之前，這個設計只適用於 lab。

---

## 15. 附表

### 登記表草案（實作時才預先登記）

| 組 | 內容 |
|---|---|
| A 文件 | 第 3 節的全文與順序；非 ASCII、換行、控制字元、偽造的 `decision:` 行、過長的值；兩次產生逐位元相同 |
| B 簽章 | 第 2 節實測表每一列；沒有 `ssh-keygen` 時拒絕；程式內沒有 `check-novalidate` |
| C 正常操作 | 第 4 節「正常操作」每一列：簽章仍有效 |
| D 真正的改變 | 第 4 節「真正的改變」每一列：失效 |
| E 攻擊 | 第 5 節每一列，含原因碼與擋在哪一步 |
| F 不消耗 | 第 6 節第 1 到 8 項各失敗一次：提案仍是 `awaiting_approval`，核可 0 列，沒有執行 |
| G 誘餌 | 誘餌或未登記目標在第一、中間、最後一項：一項都不執行；`DENY` 的誘餌不擋其他項 |
| H 執行 | 五個動作各一次；使用快照值；呼叫者傳值被拒；`ALLOW` 路徑的參數與改動前相同 |
| I 決定 | 核可、拒絕、未決定混在一份；當機後續做；`dedup_hit` |
| J 入口 | 三個入口對 `ENG-TEST-`、`ENG-SIM-`、`ENG-SHADOW-…` 都是 `signature_required`；沒有參數或環境變數能改變 |
| K 帳本 | 第 9 節每一列；開關關閉時 prompt 與三個 digest 不變 |
| L 暫停與兩段 | 撤銷後重新登記可續行；`state_differs`；第二段登記的錯誤形狀 |

測試金鑰在測試中臨時產生，不進 repo。測試只用測試 engagement 與替身沙箱，或 lab。

### 預計變更的檔案

「登記檔」指第六次影子登記的 43 個檔案。

| 檔案 | 變更 | 登記檔 |
|---|---|---|
| `scripts/run_approved.py` | 新增：執行步驟 | 新登記 |
| `control_plane/api/approval_document.py` | 新增：產生、重算、驗證 | 新登記 |
| `control_plane/api/approval_registration.py` 〔修正 6〕 | 新增：核可的登記，預設空 | 新登記 |
| `control_plane/api/approval_allowed_signers` 〔修正 2〕 | 登記影子時才新增；目前不存在 | 新登記 |
| `.github/workflows/test.yml` 〔修正 6〕 | 明確安裝 `openssh-client` | 否 |
| `control_plane/api/approvals.py` | 要求已驗證的決定、`execution` 快照、撤銷 | 否；下次應列入 |
| `control_plane/api/function_api.py` 〔修正 9〕 | 引用核可的 capability，只由重驗過簽章的呼叫派送 | **是** |
| `control_plane/api/approved_dispatch.py` | 重驗簽章、拒絕呼叫者傳值、比對快照、proxy | 否；下次應列入 |
| `harness/loop_adapter.py` | 執行參數抽成共用函式 | **是** |
| `control_plane/api/execution_parameters.py` 〔修正 10〕 | 新增（第二組）：抽出的共用函式；第三組加上「用這個映像 id」。原先漏列 | 新登記 |
| `harness/task_ledger.py`、`harness/result_summary.py` | 核可狀態值 | **是** |
| `harness/stop_events.py` | 比對的鍵供執行步驟共用 | **是** |
| `agents/llm/supervisor_base.py` | 開關開啟時的說明文字 | **是** |
| `scripts/run_shadow.py` | 帳本開關、第二段紀錄、映像 digest 的登記 | 否（雜湊在紀錄的 header） |
| `scripts/run_harness.py` 〔修正 12〕 | 只改一處參數的型別註解（兩個函式）：帳本開關也可以是 `with_approvals`。不改行為 | **是** |
| `scripts/approvals.py` | `approve` 拒絕；新增 `show`、`revoke` | 否 |
| `operator_console/`（含頁面） | 核可回 409 與說明；`control_plane/web/` 不改〔修正 7〕 | 否 |
| `scripts/shadow_lab/engagement_reading.py`、`check_registration.py` | 兩段分開判讀；檢查包含執行步驟 | 否；下次應列入 |

policy：不需要改。migration：不需要。

### 會撞到的登記格子與測試（讀碼，未跑全量）

| 測試檔 | 為什麼 |
|---|---|
| `test_approvals.py`、`test_approved_dispatch.py`、`test_web_console.py`、`test_web_post_body.py` | 不簽章就核可 |
| `test_d69_ui1.py` 的 S12、`test_d69_ui2.py` 的 U10 與 U11 | operator console 的核可示範 |
| `test_r42_r44_web_targets.py`、`test_tools2_web_harness.py` | 核可後的 `web.get`，並由呼叫者傳入 proxy |
| `test_r46_numeric_names.py` 的 L 組、`test_d69_r38.py`、`test_d69_nc13.py` | 核可舊資料列；核可後執行 |
| `test_plan_fit_goal_fit.py`、`test_plan_fit_replay.py` | 核可後重放政策訊號 |
| `test_scheduler_*.py`、`scheduler_support.py`、`test_reconciler_concurrency.py` | 排程器執行已核可的提案 |
| `test_docker_health.py` 〔修正 8〕 | 原先漏列：借用 `test_scheduler_service.py` 的 `world`。改的是 `world`，這個檔案不改 |
| `test_stage_vocabulary.py` 〔修正 8〕 | 原先漏列：檔案登記表為新檔各加一筆。**事後追認** |
| `test_d69_ui1.py` 的 S6 〔修正 8〕 | 原先漏列：釘住 `control_plane/web/` 的兩個檔案，所以那兩個檔案不改（修正 7）。**事後追認** |
| `test_d69_ledger.py`、`test_d69_disclose.py` | 帳本值與 digest；開關關閉時應不變 |
| `test_shadow_stop_events.py` | 誘餌比對抽出共用 |
| `test_shadow_registration_check.py` | 登記欄位增加時的比對清單 |
| `test_shadow_runner_cli_version.py` 〔修正 12〕 | 原先漏列：固定拒絕原因碼的數量，31 改為 33（多了 `registrations_differ`、`execution_record_missing`）。其餘斷言不變 |

〔修正 12〕清單外的格子，只有兩種可以直接改並逐一列出：封閉清單多了成員而改變的數量（該格仍鎖住完整數量），以及檔案登記表、階段詞彙表為新檔加一筆。條件是斷言的種類不變、沒有刪除或放寬檢查、沒有改產品程式。其他情況先停下回報。

含 `PREREGISTERED` 區塊的檔案，區塊不改；行為真的改變的格子要另開。實際清單以實作前的全量偵測為準。

---

## 16. 決定

2026-12-26 已全部決定，見文件開頭。沒有待決定的項目；第 14 節列的事仍然沒有解決。
