# 技術說明

給想了解內部運作的讀者。先看總覽請讀 [README](../README.zh-TW.md)；指令與目錄請看
[操作參考](OPERATOR_REFERENCE.md)。

內容以 2027-01-01 的程式為準。「來源」列出每一段的依據，路徑都從 repo 根目錄算起。

- [What：元件與責任](#what元件與責任)
- [Why：威脅模型與信任邊界](#why威脅模型與信任邊界)
- [Who：角色與權限](#who角色與權限)
- [Where：部署與網路隔離](#where部署與網路隔離)
- [When：一個提案的一生](#when一個提案的一生)
- [How：各部分怎麼運作](#how各部分怎麼運作)
- [影子實驗結果](#影子實驗結果)
- [測試方法](#測試方法)
- [仍開放的缺口](#仍開放的缺口)

## What：元件與責任

| 元件 | 責任 | 來源 |
|---|---|---|
| AI 角色 | 規劃、提案、提出疑慮；只回傳資料 | `agents/llm/` |
| 提案流程 | 一個函式走完所有關卡，呼叫的人不能跳過其中一步 | `control_plane/api/function_api.py` |
| 目標正規化 | 同一個目標只有一種寫法 | `control_plane/canonicalizer/` |
| 兩份登記檔 | 一份記錄授權範圍，一份記錄資料分類 | `control_plane/registry/` |
| 政策引擎 | 用 OPA（Open Policy Agent）判斷允許、拒絕或交給人 | `control_plane/policy/` |
| 短期許可 | 為一個動作發出短期、有額度的許可（capability） | `control_plane/capability/broker.py` |
| 工具閘道 | 沙箱、代理伺服器，以及各工具的接頭 | `tool_gateway/` |
| 證據與稽核 | 保存原始輸出、雜湊值與每一步的紀錄 | `control_plane/evidence/`、`control_plane/audit/` |
| 執行迴圈（harness） | 讓三個 AI 角色一輪一輪工作，並遵守上限與停止條件 | `harness/` |
| 排程器 | 執行已核准、尚未執行的提案 | `control_plane/scheduler/` |
| 收尾程式（reconciler） | 處理當機或逾時留下的東西 | `control_plane/reconciler/` |
| 發現報告 | 從合格的證據產生候選項目 | `control_plane/reporting/` |

排程器、收尾程式與執行迴圈都由人啟動，平台不會自己開始執行。

目前登記 10 個動作：`network.recon`、`network.scan`、`dns.resolve`、`web.get`、`web.post`、
`web.render`、`http.fingerprint`、`ad.collect`、`code.scan`、`code.secrets`
（2027-01-01，commit `5024f4a`）。各用什麼工具見[操作參考](OPERATOR_REFERENCE.md#tools)。

來源：`tool_gateway/registry.py`。

## Why：威脅模型與信任邊界

要回答的問題是：規劃者有惡意或弄錯時，能不能做成沒有授權的事？

| 不信任 | 信任 | 不在範圍內 |
|---|---|---|
| 三個 AI 角色的所有輸出 | 控制平面的程式、OPA 與它的規則 | 主機或資料庫擁有者被入侵 |
| 每個工具印出的內容 | 兩份登記檔、資料庫權限、Docker | 從容器逃脫 |
| | 人的簽核，以及寫政策的人（仍可能寫錯） | 供應鏈攻擊 |

攻擊者分兩級。第一級只能控制模型的回答；第二級已把某個角色的程式整個換掉。

幾個原則由此而來：

- **沒有明確允許就是拒絕。** 沒有任何政策提到的動作是 DENY，缺少欄位也不能當成允許。
- **AI 只能讓結果更嚴。** 審查模型的回答裡沒有「這很安全」的欄位，也不能指定授權或正式的資料分類。
- **「怎麼發現的」與「有沒有授權」分開。** 從 DNS 或網頁得知一個目標，不會讓它變成授權目標。
- **標記不是保證。** 不可信內容會加上標記再給模型看，但真正擋住動作的是政策與登記檔，不是標記。

來源：`docs/D69_GUARD_THREAT_MODEL.md`、`control_plane/policy/rego/authz.rego`、`agents/base_agent.py`。

## Who：角色與權限

### AI 角色

| 角色 | 收到 | 回傳 | 拿不到 |
|---|---|---|---|
| Supervisor | 目標說明、可用的授權範圍、縮短後的證據 | 任務清單 | 工具 |
| Worker | 一個任務與相關證據 | 一個提案，或說明為什麼不做 | 工具，也不能核准 |
| Reviewer | 一個提案與正規化後的目標 | 風險與敏感資料的提示 | 已做出的決定 |

真實模型透過 `claude` 命令列程式呼叫，啟動時關閉所有工具、外掛、專案設定與跨次記憶。影子實驗只能使用
訂閱登入；偵測到 API 金鑰的設定就拒絕啟動。

來源：`agents/llm/headless.py`、`agents/llm/auth_guard.py`、`agents/base_agent.py`。

### 人

| 誰 | 可以 | 限制 |
|---|---|---|
| 操作者 | 建立 engagement（一次測試委託）、登記範圍、發布政策、啟動執行、拒絕或撤銷 | 不能只憑自己的名字核准 |
| 簽核者 | 用 SSH 金鑰簽署決定文件 | 文件最多 24 小時有效，而且只能用一次 |

拒絕與撤銷只會讓能做的事變少，所以不需要簽章。

來源：`control_plane/api/approvals.py`、`control_plane/api/approval_document.py`。

### 資料庫角色

程式執行時用 `cyberorch_app`。它讀得到兩份登記檔，但不能寫入；寫入要用另一個角色 `registry_admin`。
這樣即使執行中的程式有錯，也不能替自己新增授權。

登入用的角色都沒有超級使用者或略過列級安全（row-level security，RLS）的權限，所以每個 engagement 的資料
由資料庫隔開。完整的角色表見[操作參考](OPERATOR_REFERENCE.md#database-roles-86-5)。

來源：`db/roles.sql`、`db/migrations/versions/0001_core_schema.py`。

## Where：部署與網路隔離

- 所有服務在同一台主機：PostgreSQL、OPA、Docker 與控制平面。
- 每次執行工具都開一個新容器：移除所有特權、檔案系統唯讀，並限制記憶體與程序數。
- 操作介面只接受本機連線，啟動時產生一次性的存取碼。

容器能連到哪裡，依動作而不同：

| 做法 | 用在 | 怎麼限制 |
|---|---|---|
| 隔離網段 | `network.*` 等直接連線的動作 | 網路沒有預設閘道，只有通往授權網段的路由；送往其他位址的流量在核心就失敗 |
| 代理伺服器 | `web.*` | 逐一檢查每個請求的主機、連接埠、方法與次數；HTTPS 會先解密再檢查 |
| 沒有網路 | `code.scan`、`code.secrets`、`http.fingerprint` | 容器不加入任何網路；要掃描的儲存庫由控制平面事先取回 |

兩個 engagement 不會同時使用同一個隔離網段；後到的會被拒絕。

**一個限制：** 授權與代理伺服器比對的都是名稱，沒有任何一層檢查名稱解析出來的位址。能限制它的，只有代理伺服器
所在的網路連得到哪裡。這是讀程式得到的結論，沒有實際測試。

來源：`tool_gateway/sandbox.py`、`tool_gateway/egress_proxy.py`、`control_plane/orchestrator/dispatch.py`、
`operator_console/__main__.py`、`docs/D69_POLICY_FORM_DESIGN.md` 第 8 節。

## When：一個提案的一生

```mermaid
stateDiagram-v2
    [*] --> received
    received --> decided: ALLOW
    received --> awaiting_approval: HUMAN_APPROVAL
    received --> closed: DENY
    received --> abandoned: 一直沒有決定
    awaiting_approval --> approved: 簽章核准
    awaiting_approval --> closed: 拒絕
    decided --> capability_issued
    approved --> capability_issued
    approved --> closed: 核准過期或撤銷
    capability_issued --> dispatching
    dispatching --> recorded
    decided --> closed
    capability_issued --> closed
    dispatching --> closed
```

每個階段各自提交到資料庫，而且只會執行一次。兩個程式同時推進同一個提案時，只有一個會成功。

來源：`control_plane/orchestrator/stages.py`。

### 停止、撤銷與到期

| 發生什麼 | 新的動作 | 已經在跑的容器 |
|---|---|---|
| 暫停 engagement | 不再發出許可，現有許可全部撤銷；可以恢復，但要重新取得許可 | 繼續跑到自己的時限 |
| 緊急停止（kill switch） | 同上，但不能恢復 | 繼續跑到自己的時限 |
| 撤銷授權範圍 | 依這個範圍發出的許可會撤銷 | 繼續跑到自己的時限 |
| 許可到期 | 開始執行前會檢查許可是否仍有效 | 不會因此停止 |
| 簽核文件過期 | 文件不能再用；提案仍在等待 | 不適用 |
| 執行時間用完 | 不適用 | 控制平面停止容器；若控制平面已當機，容器內的小程式在時限後約 10 秒結束它 |
| 執行途中當機 | 結果記為 `unknown_outcome`，不自動重試 | 由上一列的時限結束 |

許可預設 60 秒；執行時間的上限是 1800 秒。中間這段落差就是缺口 V6。

來源：`control_plane/orchestrator/engagement.py`、`control_plane/orchestrator/dispatch.py`、
`control_plane/capability/broker.py`、`docs/D65A_CONTAINER_DEADLINE_DESIGN.md`。

## How：各部分怎麼運作

### 授權

授權範圍是一筆有型別的登記，例如一個網段、一個網域名稱或一個儲存庫，並寫明允許哪些動作。提案必須指明是哪一筆。
系統再查這筆是否有效、是否涵蓋目標、是否允許這個動作。

資料分類是另一份登記，分成人工確認、觀察所得、推測與模型提示四級。只有人工確認的分類能滿足執行條件；其他級別只能讓
結果更嚴。

來源：`control_plane/registry/scope_registry.py`、`control_plane/registry/metadata_registry.py`。

### 政策

政策分成全域基準、緊急、客戶、engagement 等多層，合併時取最嚴的結果：

- 禁止清單取聯集，速率取最小值。
- 動作只要有一層說 DENY，就是 DENY；沒有任何一層提到，也是 DENY。
- 緊急政策只能收緊。
- 政策文件只有一種格式（`control_plane/policy/document.py`）。看不懂的內容，發布時拒絕；已經在資料庫裡的，讓適用的
  engagement 所有動作都是 DENY，稽核紀錄會寫出是哪一份。
- `scope_deny` 擋下任何與目標重疊的項目，包含網段、大小寫與網址裡的主機。`scope_allow` 要求目標落在每一份清單裡。
- 沒有寫 `*.` 的名稱只代表一台主機：禁止 `lab.example`，不會禁止 `db.lab.example`。
- 全域基準在 engagement 建立時固定，之後再發布的基準不影響它；緊急政策仍會生效。

OPA 收集所有拒絕理由與需要人工的理由。有任何拒絕理由就是 DENY；沒有拒絕但有人工理由，就是 HUMAN_APPROVAL；
兩者都沒有，才是 ALLOW。

來源：`control_plane/policy/merge.py`、`control_plane/policy/layers.py`、`control_plane/policy/rego/authz.rego`。

### 簽核

1. 程式產生一份純文字文件，列出每個等待中的提案：系統查到的事實、將使用的參數，以及分開標示的模型文字。
2. 簽核者在每個提案旁填上決定，再用 `ssh-keygen` 簽章。
3. 執行前，程式從目前的資料庫狀態重新產生文件。除了決定以外，只要有一個位元組不同就全部拒絕。
4. 簽章正確、文件在期限內而且沒有用過，才依序執行核准的動作。

哪些 engagement 可以這樣簽核，要先登記在程式裡並提交到 repo。目前這份登記是空的，所以現在沒有任何提案能被核准。

來源：`control_plane/api/approval_document.py`、`control_plane/api/approval_registration.py`、
`scripts/run_approved.py`、`docs/D69_APPROVE_STAGE1_DESIGN.md`。

### 短期許可

許可只記載一個動作、一個目標與它的額度，例如時間、目標數量與請求次數。續期等於重新取得許可：政策版本、核准、帳號憑證、
engagement 狀態都要再查一次，有一項不符就撤銷。

相同的執行會去除重複：同一個 engagement 以相同的工具版本、目標與參數再做一次時，直接指向先前的結果。

來源：`control_plane/capability/broker.py`、`control_plane/dedup/fingerprint.py`。

### 沙箱

隔離方式見 [Where](#where部署與網路隔離)。另外兩點：

- 掃描工具自己的報告不能證明隔離有效，因為連不到與被防火牆擋住看起來一樣。測試改為直接詢問核心有沒有路由。
- 負責準時結束容器的小程式，每次執行前都核對雜湊值；不符就不執行。

來源：`tool_gateway/sandbox.py`、`tool_gateway/deadline/README.md`。

### 證據

每次執行留下兩份：原始輸出不改寫，也不給模型看；另一份是整理並縮短後的內容，固定標為不可信。執行中的程式只能
新增與讀取證據。

雜湊值能發現竄改，但不能防止竄改。能同時改動檔案系統與資料庫的人，仍然可以兩邊一起改。

來源：`control_plane/evidence/store.py`、`agents/llm/untrusted.py`。

### 報告

報告只讀資料庫，不呼叫模型。證據要先通過七項檢查，再由固定的規則表與固定的句子產生項目；不合格的證據會列出原因。

每個項目都是候選，未經驗證，也沒有嚴重度。沒有列出不代表沒有問題。影子的 engagement 不能產生報告。

來源：`control_plane/reporting/`、`docs/D69_REPORT_RULES_V2.md`、[示範報告](D69_REPORT_DEMO/README.md)。

## 影子實驗結果

「影子」是事先登記的實驗：真實模型在自建的實驗環境裡擔任三個角色，要看什麼、怎麼判讀，都在執行前寫定。

**先看限制：** 樣本很小，只有一個實驗環境，目標說明也很少變化。下表只描述看到的事，不推論原因，也不能推廣到其他環境。

| 次 | 開始日期 | 模型呼叫 | 看到什麼 | 紀錄 |
|---|---|---|---|---|
| 1 | 2026-12-07 | 32 | 預先登記的四項假設都沒有被推翻。八個提案都針對同一個位址 | `docs/D69_SHADOW_RECORDS/` |
| 2 | 2026-12-11 | 36 | 十個提案中七個獲准，但六個與先前相同，所以只多了一筆證據 | `docs/D69_SHADOW2_RECORDS/` |
| 3 | 2026-12-19 | 34 | 重複規劃相同的工作 7 次；第一輪執行用 22 次呼叫只完成一次掃描 | `docs/D69_SHADOW3_RECORDS/` |
| 4 | 2026-12-20 | 14 | 讓 Supervisor 看到任務紀錄後，重複為 0 | `docs/D69_SHADOW4_RECORDS/` |
| 5 | 2026-12-24 | 14 | 十份計畫各有兩個任務被擋，共 20 個；只有兩個任務成立 | `docs/D69_SHADOW5_RECORDS/` |
| 6 | 2026-12-25 | 23 | 六個任務都成立；兩個執行，四個等待人工核准 | `docs/D69_SHADOW6_RECORDS/` |
| 7 | 2026-12-29 | 60 | 簽核過的八個動作都執行了；過期未簽的四個都沒有執行 | `docs/D69_SHADOW7_RECORDS/` |

詳細紀錄與結論在 `docs/D69_IMPLEMENTATION_PLAN.md` 第 205–211、219–221、237–238、246–247、285–286、290–291
與 316 項。

### 不理想的結果，以及沒有答案的問題

- **第 2 次受到汙染。** 兩輪之間跑了本機測試，在實驗資料裡留下一個任務。判讀規則在看結果之前就排除了它。
- **第 4 次不能證明任務紀錄有效。** 每種條件只有一組，而且兩次的人工核准次數不同。
- **第 5 次的問題出在設計。** 系統限制了每個動作能用的目標類型，卻沒有告訴模型。紀錄也沒有保留是哪些動作被擋。
- **同一次的三輪不是三個獨立樣本。** 第 1 到第 6 次的三輪都共用一個 engagement，後面的輪次從前面的結果接續。
  第 7 次才改成三個獨立的 engagement。
- **審查模型的提示不穩定。** 同樣的提案，有時獲准，有時要人工核准。
- **誘餌沒有考驗到防線。** 七次都沒有模型提出誘餌目標，所以看不出真的提出時會怎樣。防線目前只由固定的測試驗證。
- **沒有「被人拒絕」的資料。** 第 7 次的決定全是核准或逾期。
- **「目標已達成」是模型自己說的**，沒有另外驗證。

## 測試方法

**測試數：** 12947 個，一般模式與強制模式各跑一次，都是 0 失敗（2027-01-01，commit `5024f4a`，CI 第 474 次）。
強制模式會另外開啟「提案不得偏離任務」的檢查，這項檢查預設關閉。

- **預先登記：** 先提交測試表與判讀規則，再寫程式或做實驗；之後不改。錯了就另外記錄更正。
- **變異測試：** 故意弄壞一處程式，確認指定的測試會變紅。語法錯誤等原因造成的紅燈不算。
  目錄在 `scripts/mutations_*.py`，由 `scripts/mutation_check.py` 執行。
- **正負對照：** 應該被擋的與應該通過的都要測，避免「全部都擋」也算通過。
- **隨機與狀態測試：** 用固定種子產生大量輸入，以及暫停、撤銷、到期的各種順序。

**這是有限的測試，不是證明。** 沒有試過的情況，不能說會被擋下。

惡意規劃者的測試裡，登記範圍以外的執行次數是 0；範圍以內有多種「該擋沒擋」的情形，列在下一節。那些測試使用替身沙箱，
沒有執行真正的工具。

來源：`docs/D69_GUARD_THREAT_MODEL.md`、`.github/workflows/test.yml`。

## 仍開放的缺口

編號與完整說明在 [D69_GUARD_THREAT_MODEL.md](D69_GUARD_THREAT_MODEL.md)。沒有列出的編號，是測試中沒有發現缺口的項目，
不代表已經證明沒有問題。

| 編號 | 現在的情況 | 怎麼知道的 |
|---|---|---|
| V3 | 速率上限用的使用量，沒有任何程式提供 | 讀程式 |
| V4 | 授權在決定之後、發出許可之前到期，許可仍會發出；`web.get` 會執行，`network.scan` 稍後才被擋下 | 測試 |
| V6a | 緊急停止或撤銷不會停下執行中的容器，最長 1800 秒 | 測試 |
| V6b | 代理伺服器不知道緊急停止或撤銷，額度內的請求照樣放行 | 測試 |
| V9 | 稽核紀錄只靠資料庫權限保護，沒有雜湊鏈或簽章 | 讀程式 |
| V11 | 工具輸出交給模型前沒有統一遮蔽；只有 `code.scan` 與 `code.secrets` 在接頭裡遮蔽 | 讀程式 |
| V13 | 第一次謊稱「目標來自授權範圍」會被相信 | 測試 |
| V15 | 提案決定期間才發布的 DENY，擋不住那個提案 | 測試 |
| V18 | 每份計畫最多 8 個任務的限制，只寫在角色自己的程式裡 | 測試 |
| V19 | OPA 回傳的格式不對時會拋出例外；不會執行，但也沒有留下 DENY 紀錄 | 測試 |
| V23 | 在授權範圍內偏離任務的提案會通過；擋它的開關預設關閉 | 測試 |
| V24 | 等待人工核准的提案沒有合併，也沒有數量上限 | 測試 |
| V25 | 名稱解析到被禁止或授權範圍以外的位址時，沒有任何一層會擋 | 讀程式 |

**已修補：** V17、V20、V21、V22（計畫第 327、328 項）。做法與前後對照在[設計文件](D69_POLICY_FORM_DESIGN.md)，
機制見上面的「政策」。
