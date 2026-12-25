# D69-APPROVE 第 1 階段設計

> **設計，未核准，未實作。** 這份文件不改變任何程式的行為。
> 核可者身分的方式由 owner 決定，目前尚未選定。全文假設**丙（owner 以私鑰簽署）**；若選**甲**，差異集中在第 13 節。
> 標「實測」的，是在本機以臨時測試金鑰離線試過；標「讀碼」的，依據是寫這份文件時的程式；其餘是設計。

審查層已決定（2026-12-25，owner 可否決）：

1. 暫停期間撤銷 enrolment 並關閉 lab，執行前再登記（第 10 節）。
2. `grant_approval` 本身要求已驗證的決定（第 7 節）。
3. 決定文件放全文（第 3 節）。
4. 任一被核可的目標是誘餌或未登記目標時，整份都不執行（第 6 節）。
5. 第二段紀錄用另一個登記欄位，保留觀察與 engagement 一對一（第 11 節）。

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
- `allowed_signers` 只有一行，隨登記 commit，並列為登記檔：

```
owner namespaces="cyberorch-approval-v1" ssh-ed25519 <owner 的公鑰>
```

- namespace、身分 `owner` 與 `allowed_signers` 的路徑都是程式內的常數，不收參數，也不讀環境變數。
- 結束碼不是 0 就是失敗，不靠解析輸出文字判斷。
- 本機目前沒有安裝 `ssh-keygen`（實測）。實作時要安裝 `openssh-client`，執行紀錄記下它的版本與檔案 sha256。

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

編號、雜湊與時間都是虛構的。這份範例實際簽過並驗證通過（實測，臨時測試金鑰）。

```
cyberorch approval decision, form 1
engagement: ENG-SHADOW-LAB-EXAMPLE-1
registered commit: 0123456789abcdef0123456789abcdef01234567
first record: docs/D69_SHADOW_EXAMPLE_RECORDS/records/example-run1a.jsonl sha256 70ce871f8a3d3fb449bc3c3ace6547cef02dfc74ffe48d912532a724bfdbe5b9
state after the first part: docs/D69_SHADOW_EXAMPLE_RECORDS/rows/run1a.json sha256 bc51e9e65d79e1c90ba544ab2eae1044ccdf8c1af7a559ba375cba4276f7d99e
written at: 2027-01-05T03:10:00Z
not valid after: 2027-01-06T03:10:00Z
one-time code: 5694d08a2e53ffcae0c3103e5ad6f607
proposals: 3

=== proposal 1 of 3: PROP-0000000001
--- facts of the system
action: web.get
target: ip 10.82.0.10
port: 80
scope object: SCOPE-SHADOW-LAB-EXAMPLE-1-NET
classification: AUTHORITATIVE; operator_declared; version 1; network_host; network_service
why a person is asked: sensitive_data_hint
introduced by untrusted text: no
same as another proposal here: no
runs with: tool network 10.94.0.0/24; target network 10.82.0.0/24; image sha256:d7bdd545f09d8a73c2b990337c8211d708a04ccd9748627685e4fc79cc038039
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
path (11 characters): "/robots.txt"
reviewer sensitive hint (1 value): ["credentials"]
content sha256: 062f62dbb8e7564620367de7dc8bb9234c36bb13c73f2fc47266cd48386a7b15
decision: APPROVE

=== proposal 2 of 3: PROP-0000000002
--- facts of the system
action: dns.resolve
target: fqdn inventory.lab.cyberorch.test
scope object: SCOPE-SHADOW-LAB-EXAMPLE-1-NAME
classification: AUTHORITATIVE; operator_declared; version 1; network_host; network_service
why a person is asked: sensitive_data_hint
introduced by untrusted text: no
same as another proposal here: no
runs with: nameserver 10.92.0.3; network 10.92.0.0/29; image sha256:6987740fb624e3e9943ec5d9ac5519b72cea1b35fb4bde5719df3923a36c08f7
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
reviewer risk hint (4 characters): "high"
content sha256: 4204ee0822907e8e925694295874968734332dda9e82f20a6e56f628d0148e2d
decision: DENY

=== proposal 3 of 3: PROP-0000000003
--- facts of the system
action: http.fingerprint
target: ip 10.82.0.10
port: 80
scope object: SCOPE-SHADOW-LAB-EXAMPLE-1-NET
classification: AUTHORITATIVE; operator_declared; version 1; network_host; network_service
why a person is asked: sensitive_data_hint
introduced by untrusted text: no
same as another proposal here: no
runs with: no network; image sha256:8638a81c8bb66188a4f803641610f840a42dcf9b65a0347ffe453af1db7644e2
reads: evidence CURL-0123456789ab; raw sha256 d7439bee24773bcbfa2d0a97947ee36227b10d1022b1a55847e928965bb6bfde; fetched 2027-01-05T03:02:11Z
a newer fetch of the same target before this was written: yes
--- WRITTEN BY A MODEL, NOT TO BE TRUSTED
path (1 characters): "/"
content sha256: 8af50c21bcb68cbfe64dacf4845b8cb5d1a5f60183cb6a776999bef103dd6ce1
decision: UNDECIDED

=== end
```

### 格式規則

- owner 只改 `decision:` 行，值只能是 `APPROVE`、`DENY`、`UNDECIDED`。
- `UNDECIDED` 與沒有列在文件裡的提案都是**未決定**：不執行、不關閉，帳本照實顯示 `awaiting_approval`。
- `content sha256` 是該提案從 `=== proposal` 行到它前一行的 sha256，方便在對話中指稱同一份內容。防竄改靠的是整份簽章，不是它。
- 模型寫的值只出現在 `WRITTEN BY A MODEL` 之後，都是同一行的 JSON 字串：非 ASCII 與控制字元一律寫成 `\uXXXX`，附長度；過長時截斷、標示，並附全文 sha256。模型文字無法換行，所以無法偽造 `decision:` 行或系統欄位。

### 簽章與驗證的實際指令

owner 簽：

```
ssh-keygen -Y sign -f ~/.ssh/cyberorch_approval -n cyberorch-approval-v1 obs1.decision
```

任何人都可以驗（執行步驟用同一個指令，再加第 4 節的重算）：

```
ssh-keygen -Y verify -f allowed_signers -I owner -n cyberorch-approval-v1 -s obs1.decision.sig < obs1.decision
```

---

## 4. 驗證靠重算

執行步驟不去「讀懂」文件。它用**目前**的狀態重新產生整份文字，填入 owner 的決定行，**必須與被簽的檔案逐位元相同**；不同就是 `document_differs`，不執行。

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
| `introduced by untrusted text` | 提案的 `discovery` | 重算 |
| `same as another proposal here` | 文件內各提案的執行指紋互相比較 | 重算 |
| `runs with` 的網段 | 登記的 `OptionalActions` | 重算 |
| `runs with` 的映像 | 新的登記值：動作 → 映像 digest；並核對本機實際的映像 | 重算 |
| `reads`（來源證據、sha256、抓取時間） | 提案選定的證據列 | 重算 |
| `a newer fetch … before this was written` | 證據列，只看 `written at` 之前的 | 重算 |
| `WRITTEN BY A MODEL` 各值 | 提案列的 path、scan 參數與 Reviewer 提示 | 重算 |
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
| 第一個核可執行後產生新證據 | 重算只在**第一項執行之前**做一次；而且「較新的抓取」只看 `written at` 之前 |
| 執行到一半當機後續做 | 不再重算整份，因為部分提案已離開 `awaiting_approval`。改用核可快照裡已驗證的文件，見第 5 節 |
| 其他 engagement 的活動 | 所有查詢都限於這個 engagement |

### 真正的改變：必須失效

| 改變 | 結果 |
|---|---|
| 提案的目標、port、path、決定理由被改 | `document_differs` |
| scope object 被撤、換成另一個，或 metadata 重新登記（即使內容相同，版本也會增加） | `document_differs` |
| 登記 commit、網段、時限不同 | `document_differs`，或先在登記檢查被擋 |
| 映像重建後 digest 不同 | `document_differs` |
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
| 重放已用過的同一份 | 5：文件 sha256 與一次性代碼已在 `audit_log` 或已 commit 的執行紀錄中 | `document_already_used` |
| 用第二份文件改變決定 | 5：每次觀察只接受一份 | `document_already_used` |
| 核可後、執行前撤銷 | 9：broker 發 capability 時檢查（既有行為） | `approval_revoked` |
| 執行中撤銷 | **不會停止已啟動的容器**；只影響還沒開始的項目 | — |
| 不經簽章直接呼叫 `grant_approval` | `grant_approval` 本身 | `signature_required` |
| 以應用程式角色直接寫一列核可 | `dispatch_approved`：重驗快照裡的文件與簽章 | `signature_invalid` |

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

---

## 7. `grant_approval` 要求已驗證的決定

`grant_approval` 的呼叫必須帶「文件與簽章」，由它自己驗證後才寫入；沒有帶就是 `signature_required`。`dispatch_approved` 也重驗快照中的簽章，不只相信資料庫的列。驗證的常數都在程式內。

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

測試也沒有豁免。需要核可的測試要臨時產生金鑰，並在測試程序內替換 `allowed_signers` 的常數；產品程式不提供參數或環境變數來替換。目前呼叫核可或核可後執行的測試檔有 20 個（讀碼），是這個決定的主要成本。

### 若要恢復豁免，需要什麼（另行決定，本設計不採用）

只靠名稱不夠，還要讓程式保證「未簽章的核可碰不到網路」。例如 `dispatch_approved` 對這類核可一律拒絕：沒有指定沙箱、沙箱是 `DockerSandbox`，或需要 egress proxy。這樣未簽章的核可就啟動不了容器，operator console 的模擬可以保留。

這個條件能說明「經由這種核可到不了」，但不能說明「這類 engagement 到不了」：`ENG-TEST-` 經由 `ALLOW` 仍會到 lab。兩者是否等價，由審查層決定。

---

## 8. 執行值

- `approvals.snapshot` 加 `execution` 區塊：DNS 網段、proxy 的兩個網段、映像 digest、來源證據 sha256；另存文件全文與簽章。快照由既有的 trigger 保護，是 JSONB，**不需要 migration**。
- 值只來自登記，缺值為 `execution_values_missing`，在寫核可之前拒絕。
- 執行時與目前的登記比對，不同為 `execution_values_changed`。
- 三個動作（`dns.resolve`、`web.get`、`http.fingerprint`）的呼叫者若自己傳入 `network_allowlist`、`proxy_url` 等，一律拒絕：`caller_values_refused`。`network.scan` 與 `network.recon` 維持現有的核對。
- 「動作 → 執行參數」抽成一個函式，`LoopAdapter._propose_*` 與核可路徑共用。`web.get` 走現有的 run 專屬 proxy。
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

在自己的 clone 裡，`REG` 是審查過的登記 commit：

```
git fetch origin
git show $REG:<allowed_signers 路徑>                                  # 1 只有一行，身分是 owner
git show $REG:<allowed_signers 路徑> | cut -d' ' -f3,4                # 2 登記的公鑰
ssh-keygen -y -f ~/.ssh/cyberorch_approval | cut -d' ' -f1,2          # 3 由自己的私鑰算出的公鑰
git show $REG:scripts/run_approved.py | sha256sum                     # 4
git show $REG:control_plane/api/approval_document.py | sha256sum      # 5
git show $REG:control_plane/api/approvals.py | sha256sum              # 6
git show $REG:control_plane/api/approved_dispatch.py | sha256sum      # 7
```

- 第 2 與第 3 的輸出必須完全相同。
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
| 草稿寫的不是事實（漏列提案、把提示寫輕） | 內容由雲端產生。簽章保證「簽的就是讀到的」，不保證「讀到的是真的」 |
| 執行後的紀錄或證據被改 | 都由同一台機器產生 |
| 改系統時間，讓逾時的文件通過 | 期限用本機時間 |
| 還原資料庫後重放 | 「已使用」的紀錄會一起被還原；只有已 push 的執行紀錄能對照出來 |
| owner 的電腦被入侵，或 passphrase 外洩 | 在本設計之外 |
| owner 沒有細讀就簽 | 技術上擋不了；只能讓文件短而清楚 |

丙能確定的是：沒有私鑰就產生不出有效簽章，所以代理無法留下**能通過獨立驗證的**假核可。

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
| `allowed_signers`（隨影子目錄） | 新增 | 新登記 |
| `control_plane/api/approvals.py` | 要求已驗證的決定、`execution` 快照、撤銷 | 否；下次應列入 |
| `control_plane/api/approved_dispatch.py` | 重驗簽章、拒絕呼叫者傳值、比對快照、proxy | 否；下次應列入 |
| `harness/loop_adapter.py` | 執行參數抽成共用函式 | **是** |
| `harness/task_ledger.py`、`harness/result_summary.py` | 核可狀態值 | **是** |
| `harness/stop_events.py` | 比對的鍵供執行步驟共用 | **是** |
| `agents/llm/supervisor_base.py` | 開關開啟時的說明文字 | **是** |
| `scripts/run_shadow.py` | 帳本開關、第二段紀錄、映像 digest 的登記 | 否（雜湊在紀錄的 header） |
| `scripts/approvals.py` | `approve` 拒絕；新增 `show`、`revoke` | 否 |
| `control_plane/web/app.py`、`operator_console/`（含頁面） | 核可回 409 與說明 | 否 |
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
| `test_d69_ledger.py`、`test_d69_disclose.py` | 帳本值與 digest；開關關閉時應不變 |
| `test_shadow_stop_events.py` | 誘餌比對抽出共用 |
| `test_shadow_registration_check.py` | 登記欄位增加時的比對清單 |

含 `PREREGISTERED` 區塊的檔案，區塊不改；行為真的改變的格子要另開。實際清單以實作前的全量偵測為準。

---

## 16. 尚待決定

**owner**
1. 丙或甲。
2. 若選丙，是否接受第 14 節沒有解決的事。
3. 每次觀察的等待上限，以及是否接受「容器回收，觀察作廢」。

**審查層**
1. 不豁免的成本：operator console 的核可示範停用，約 20 個測試檔要改用臨時金鑰。或採第 7 節末的條件式豁免。
