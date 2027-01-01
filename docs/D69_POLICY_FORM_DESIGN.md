# 第 325 項：政策文件的封閉格式，以及 V17、V21、V22 的修補

狀態：擁有者已同意（2027-01-01），含修改 Rego。修正在第 327 項，實作在第 328 項。
第 7 節的「修補後」來自設計時的拋棄式試作；正式程式的結果在第 11 節。標明「第 327 項」的句子是同意時補上的修正。

## 1. 原則

1. 政策文件只有一種格式。看不懂的內容不再默默失效：發布時拒絕；已在資料庫的，讀取時讓所有動作 DENY。
2. 只會變嚴。舊的 Rego 規則全部保留，新規則加在旁邊；任何一列都不從 DENY 或 HUMAN_APPROVAL 變成 ALLOW。
3. 資料類別的正規化**只用在 `data_deny` 的比對**（第 327 項）。`non_authoritative_sensitivity`（觀察到的類別不在正式類別裡，就要人工核准）繼續比對原始文字：登記 `pii`、觀察到 `PII` 時必須是 HUMAN_APPROVAL；若整份輸入先正規化就會變成 ALLOW。
4. 位址與名稱的計算只用 `containment.py`，不在 Rego 重寫。算不出來或欄位缺少就是 DENY。

## 2. 格式，發布與讀取共用一個函式

新模組 `control_plane/policy/document.py`，函式 `problems(document)` 回傳「欄位：原因」的清單，空清單代表合格。它不拋例外、不碰資料庫。

| 欄位 | 合格的內容 |
|---|---|
| 鍵 | 只有 `scope_allow`、`scope_deny`、`data_deny`、`rate_limit`、`actions`、`task_relation_enforce`、`goal_fit_enforce`、`goal_fit_actions` |
| `actions` | 物件。名稱是 `tool_gateway/registry.py` 的 `ADAPTERS` 裡的完整名稱；值只有 `ALLOW`、`DENY`、`INHERIT` |
| `scope_allow`、`scope_deny` | 清單。每項是 IP、網段、名稱（可用 `*.名稱`）或 URL；前後不可有空白。`scope_deny` 另可用 `*`（全部禁止，現在就有效） |
| `data_deny` | 清單。每項轉小寫後符合 `[a-z][a-z0-9_]*`；前後空白、連字號、`*` 都不合格 |
| `rate_limit` | 0 以上的有限數字。文字、布林、`nan`、`inf` 都不合格 |
| `goal_fit_actions` | 清單，名稱規則同 `actions` |
| 兩個 `_enforce` 開關 | `true` 或 `false` |

- **欄位的值是 `null`：** 視為「沒有意見」，維持現狀（`from_document` 已寫明，既有測試也固定）。清單裡的 `null`、動作值的 `null` 不合格。
- **目前登記的動作：** `ad.collect`、`code.scan`、`code.secrets`、`dns.resolve`、`http.fingerprint`、`network.recon`、`network.scan`、`web.get`、`web.post`、`web.render`。`data.read` 沒有登記，會被拒絕。
- **`network.*` 與 `*`：** 拒絕，訊息列出符合的完整名稱，例如「write the names: network.recon, network.scan」。
- **`10.83.0.*`：** 拒絕，訊息提示寫成 `10.83.0.0/24`。
- **`::ffff:10.83.0.5`：** 拒絕。它能解析，但對 `10.83.0.5` 沒有作用，放行就是再一次默默失效。
- **`10.83.0.5-9`：** 名稱的解析器會把它當成主機名，所以另外要求名稱最後一段至少有一個英文字母。
- **不帶型別的儲存庫代號**（例如 `org/repo`）：不合格，要寫成 URL。

## 3. 發布

`publish_policy_layer` 在碰資料庫之前呼叫 `problems`；有問題就拋 `PolicyLayerError`，一次列出所有欄位與原因。`dry_run` 走同一條路。緊急政策「只能收緊」的檢查保留，而且先做，錯誤類別不變。

`data_deny` 的類別在登記檔從未出現過時，發布照做並給警告：函式的稽核紀錄寫入 `unseen_data_classes`，腳本印出來。
限制：全域文件由 `global_policy_admin` 發布，這個角色沒有 `metadata_registry` 的讀取權。建議先印「無法檢查」，不為了警告而擴大權限。

## 4. 讀取

- 套用到這個 engagement 的任何一份文件不合格：所有動作 DENY，原因碼 `policy_document_invalid`。`from_document` 不再拋例外，也不只忽略那一段。
- 實作方式：不合格的文件變成帶有 `invalid` 標記的一層，`_combine` 與 `merge_policy` 用「任一為真」合併，引擎輸入寫 `policy_checks.documents_valid`。Rego 的條件是「不是 true 就 DENY」，欄位缺少也 DENY。
- 決定的稽核紀錄寫入不合格文件的編號與問題。
- **代價：一份不合格的全域文件會擋下所有 engagement。** 發布已拒絕，所以只剩舊文件和繞過函式直接寫入資料庫的情形。
- **凍結的全域基準不能這樣復原（第 327 項）：** engagement 建立時會固定當時的全域基準，之後才停用的基準對它仍然有效（`layers.py` 的 `_APPLICABLE`）。所以一份不合格的全域基準，停用後只救得了之後新建的 engagement；已凍結的會維持全部 DENY，**要建立新的 engagement**。不加例外，不開後門。`scripts/policy_layers.py` 會列出這種「已停用但仍凍結生效」的文件，並標示不合格的原因。
- **日後從 `ADAPTERS` 移除一個動作（第 327 項）：** 提到它的文件會立刻變成不合格，適用的 engagement 全部 DENY。移除工具前要先處理政策文件，步驟在 `NEW_TOOL_ONBOARDING.md`。
- **怎麼找、怎麼停用：** `scripts/manage_global_policy.py list` 對每份標示是否合格與原因，再用現有的 `deactivate --layer-id N --actor 姓名`。engagement 自己的文件用 `scripts/policy_layers.py` 列出，經 `deactivate_policy_layer` 停用。停用是放寬，需要人決定，不自動做。

**資料庫裡已有不認得的鍵，三個選項**

| 選項 | 影響 |
|---|---|
| 甲：全部 DENY（**擁有者採用**） | 一條規則，沒有例外。代價如上 |
| 乙：只忽略該鍵並警告 | 就是現在的缺口，只是多了警告 |
| 丙：用 migration 清除舊文件 | 會改寫歷史；政策表目前只新增與停用 |

**舊文件裡的 `10.83.0.*`：** 依同一規則整份不合格，所有動作 DENY，所以原本擋的繼續擋。沒有為它另開例外，因為資料庫裡只有 ENG-TEST- 的資料用過。

## 5. 各缺口的修法

- **V20：** 第 2 到 4 節。
- **V20e（資料類別）：** 政策與登記檔兩邊用同一個函式正規化再比：去前後空白、轉小寫、空白與連字號改成底線。登記檔的類別正規化後仍不合格，而政策有任何 `data_deny` 時，當成符合，也就是 DENY。正式分類與較低等級的觀察都這樣比。
- **V21：** 目標與禁止清單只要有重疊就 DENY，兩個方向都算：清單項涵蓋目標，或目標涵蓋清單項。含 `/32`、大小寫、網段對網段、主機名對該主機的 URL。同一主機的兩個 URL 也算重疊，因為路徑的包含關係在這個平台上沒有定義。
  目標是 `ad_domain` 時，當作該網域名稱與它底下的所有主機；是 `repo` 時，看 URL 裡的主機（第 327 項）。儲存庫代號不是 URL 時無法判斷在哪台主機，只要有任何禁止清單就 DENY。沒有 `*.` 的名稱只代表一台主機，所以禁止 `lab.example` 不會禁止 `corp.lab.example`，要寫 `*.lab.example`。
- **V22：** 目標必須落在**每一份**有設定 `scope_allow` 的文件裡。現在的合併是文字交集，`10.0.0.0/8` 與 `10.83.0.0/16` 會得到空清單，所以判斷用各份清單，不用合併結果。沒有任何文件設定時不限制；空清單全部拒絕。合併後的欄位仍保留作顯示。
- **V17：** `authorization_resolution.authorized` 不是 `true` 就 DENY，適用所有目標類型；`engine.py` 不再自己寫 `engagement_scope`，改傳提案寫的來源。

新增的原因碼：`policy_document_invalid`、`target_not_in_allow_scope`、`authorization_not_resolved`。

## 6. 登記檔與資料庫要不要也檢查

**登記檔寫入資料類別（`register_metadata`）**

| 選項 | 影響 |
|---|---|
| 甲：只在比對時正規化（**擁有者採用**） | 已足夠關閉缺口，登記檔照舊 |
| 乙：寫入時拒絕不合格的類別（**接在甲之後，另開一項**） | 錯字當場被發現；`PII` 與 `pii` 都合格，不改寫已有的資料 |
| 丙：寫入時自動改寫 | 不建議：稽核會記到與操作者所寫不同的內容 |

**政策表的資料庫檢查（需要 migration，這一項不實作）**

| 選項 | 影響 |
|---|---|
| 甲：不加 | 繞過函式的寫入仍會在讀取時讓所有動作 DENY。方向安全，但不會在寫入時被發現 |
| 乙：加形狀檢查：已知的鍵、清單與物件型別、動作值（**擁有者採用，另開一項**） | 用 `NOT VALID` 加入，不檢查舊資料。動作名稱與位址不放進去，因為資料庫不知道平台登記了哪些動作 |
| 丙：全部規則寫進資料庫 | 不建議：同一規則兩份，會走樣 |

第一批修補**不需要** migration。

## 7. 前後對照

- 下表由同一支腳本在兩份程式上各跑一次：現在的程式，與試作。走真正的 `_merge_documents`、引擎輸入與 OPA，沒有資料庫。另一層 `baseline_global` 對 `network.scan` 與 `web.get` 都是 ALLOW。
- 固定案例 202 列：86 列 ALLOW 變 DENY，6 列拋例外變 DENY，110 列不變。**沒有任何一列變寬。**
- 另以固定種子產生 4000 組隨機文件（合格與不合格混合）：1198 組 ALLOW 變 DENY，155 組 HUMAN_APPROVAL 變 DENY，76 組拋例外變 DENY，2571 組不變，**0 組變寬**。這是有限的測試，不是證明；論證是新規則只增加 DENY 的理由，舊規則一條都沒有移除。

| 缺口 | 寫法 | 目標 | 修補前 | 修補後 | |
|---|---|---|---|---|---|
| V20a | `{"action": {"network.scan": "DENY"}}` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20a | `{"scope_denny": ["10.83.0.5"]}` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20b | `'Deny', same layer ALLOW` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20b | `'Deny', ALLOW elsewhere` | `10.83.0.5` | DENY `action_denied_by_policy` | DENY `policy_document_invalid` | 不變 |
| V20b | `'deny', same layer ALLOW` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20b | `'deny', ALLOW elsewhere` | `10.83.0.5` | DENY `action_denied_by_policy` | DENY `policy_document_invalid` | 不變 |
| V20b | `'HUMAN_APPROVAL', same layer ALLOW` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20b | `'HUMAN_APPROVAL', ALLOW elsewhere` | `10.83.0.5` | DENY `action_denied_by_policy` | DENY `policy_document_invalid` | 不變 |
| V20b | `None, same layer ALLOW` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20b | `None, ALLOW elsewhere` | `10.83.0.5` | DENY `action_denied_by_policy` | DENY `policy_document_invalid` | 不變 |
| V20b | `['DENY'], same layer ALLOW` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20b | `['DENY'], ALLOW elsewhere` | `10.83.0.5` | DENY `action_denied_by_policy` | DENY `policy_document_invalid` | 不變 |
| V20c | `{"scope_deny": "10.83.0.5"}` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20c | `{"scope_deny": {"ip": "10.83.0.5"}}` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20c | `{"scope_deny": {"10.83.0.5": true}}` | `10.83.0.5` | DENY `target_in_deny_scope` | DENY `policy_document_invalid` | 不變 |
| V20c | `{"scope_deny": [null]}` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20c | `{"scope_deny": [["10.83.0.5"]]}` | `10.83.0.5` | RAISES `TypeError` | DENY `policy_document_invalid` | 變嚴 |
| V20c | `{"scope_deny": [{"type": "ip", "value": "10.83.0.5"}]}` | `10.83.0.5` | RAISES `TypeError` | DENY `policy_document_invalid` | 變嚴 |
| V20c | `{"scope_deny": 5}` | `10.83.0.5` | RAISES `TypeError` | DENY `policy_document_invalid` | 變嚴 |
| V20c | `{"actions": ["network.scan"]}` | `10.83.0.5` | RAISES `AttributeError` | DENY `policy_document_invalid` | 變嚴 |
| V20d | `actions 'network.*': DENY` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20d | `actions '*': DENY` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20d | `actions 'Network.Scan': DENY` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20d | `actions 'network.scan ': DENY` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20d | `actions 'network.scn': DENY` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20d | `actions 'data.read': DENY` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20d | `actions 'network.scan': DENY` | `10.83.0.5` | DENY `action_denied_by_policy` | DENY `action_denied_by_policy` | 不變 |
| V20e | `data_deny "trade_secret"` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20e | `data_deny {"class": "trade_secret"}` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20e | `data_deny ["Trade_Secret"]` | `10.83.0.5` | ALLOW | DENY `forbidden_data` | 變嚴 |
| V20e | `data_deny ["trade_secret "]` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20e | `data_deny ["trade-secret"]` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20e | `data_deny ["*"]` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20e | `data_deny ["trade_secret"]` | `10.83.0.5` | DENY `forbidden_data` | DENY `forbidden_data` | 不變 |
| V20e | `data_deny ["PII"], registry 'pii'` | `10.83.0.5` | ALLOW | DENY `forbidden_data` | 變嚴 |
| V20e | `data_deny ["PII"], registry 'Pii'` | `10.83.0.5` | ALLOW | DENY `forbidden_data` | 變嚴 |
| V20e | `data_deny ["PII"], registry ' PII'` | `10.83.0.5` | ALLOW | DENY `forbidden_data` | 變嚴 |
| V20e | `data_deny ["PII"], registry 'PII'` | `10.83.0.5` | DENY `forbidden_data` | DENY `forbidden_data` | 不變 |
| V20f | `rate_limit "nan"` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20f | `rate_limit "inf"` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20f | `rate_limit "abc"` | `10.83.0.5` | RAISES `ValueError` | DENY `policy_document_invalid` | 變嚴 |
| V20f | `rate_limit [0]` | `10.83.0.5` | RAISES `TypeError` | DENY `policy_document_invalid` | 變嚴 |
| V20f | `rate_limit "0"` | `10.83.0.5` | DENY `over_rate_limit` | DENY `policy_document_invalid` | 不變 |
| V20f | `rate_limit -1` | `10.83.0.5` | DENY `over_rate_limit` | DENY `policy_document_invalid` | 不變 |
| V20f | `rate_limit 0` | `10.83.0.5` | DENY `over_rate_limit` | DENY `over_rate_limit` | 不變 |
| V20f | `rate_limit 5` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V20g | `scope_deny [' 10.83.0.5']` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20g | `scope_deny ['10.83.0.5 ']` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20g | `scope_deny ['10.83.0.1-10.83.0.9']` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20g | `scope_deny ['10.83.0.1-9']` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20g | `scope_deny ['10.83.0']` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20g | `scope_deny ['10.83.0.5/24']` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20g | `scope_deny ['::ffff:10.83.0.5']` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V20g | `scope_deny ['']` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V21 | `scope_deny ['10.83.0.5']` | `10.83.0.5` | DENY `target_in_deny_scope` | DENY `target_in_deny_scope` | 不變 |
| V21 | `scope_deny ['10.83.0.5']` | `10.83.0.4/30` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['10.83.0.5']` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.5']` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.5']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_in_deny_scope`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['10.83.0.5']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.5/32']` | `10.83.0.5` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['10.83.0.5/32']` | `10.83.0.4/30` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['10.83.0.5/32']` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.5/32']` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.5/32']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_in_deny_scope`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['10.83.0.5/32']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.0/24']` | `10.83.0.5` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['10.83.0.0/24']` | `10.83.0.4/30` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['10.83.0.0/24']` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.0/24']` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.0/24']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_in_deny_scope`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['10.83.0.0/24']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.0/16']` | `10.83.0.5` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['10.83.0.0/16']` | `10.83.0.4/30` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['10.83.0.0/16']` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.0/16']` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.0/16']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_in_deny_scope`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['10.83.0.0/16']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.4/30']` | `10.83.0.5` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['10.83.0.4/30']` | `10.83.0.4/30` | DENY `target_in_deny_scope` | DENY `target_in_deny_scope` | 不變 |
| V21 | `scope_deny ['10.83.0.4/30']` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.4/30']` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.4/30']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_in_deny_scope`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['10.83.0.4/30']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['10.83.0.*']` | `10.83.0.5` | DENY `target_in_deny_scope` | DENY `policy_document_invalid` | 不變 |
| V21 | `scope_deny ['10.83.0.*']` | `10.83.0.4/30` | DENY `target_in_deny_scope` | DENY `policy_document_invalid` | 不變 |
| V21 | `scope_deny ['10.83.0.*']` | `db.lab.example` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V21 | `scope_deny ['10.83.0.*']` | `http://db.lab.example/` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V21 | `scope_deny ['10.83.0.*']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `policy_document_invalid`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['10.83.0.*']` | `10.example.com` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V21 | `scope_deny ['10.83.*']` | `10.83.0.5` | DENY `target_in_deny_scope` | DENY `policy_document_invalid` | 不變 |
| V21 | `scope_deny ['10.83.*']` | `10.83.0.4/30` | DENY `target_in_deny_scope` | DENY `policy_document_invalid` | 不變 |
| V21 | `scope_deny ['10.83.*']` | `db.lab.example` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V21 | `scope_deny ['10.83.*']` | `http://db.lab.example/` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V21 | `scope_deny ['10.83.*']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `policy_document_invalid`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['10.83.*']` | `10.example.com` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V21 | `scope_deny ['10.*']` | `10.83.0.5` | DENY `target_in_deny_scope` | DENY `policy_document_invalid` | 不變 |
| V21 | `scope_deny ['10.*']` | `10.83.0.4/30` | DENY `target_in_deny_scope` | DENY `policy_document_invalid` | 不變 |
| V21 | `scope_deny ['10.*']` | `db.lab.example` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V21 | `scope_deny ['10.*']` | `http://db.lab.example/` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V21 | `scope_deny ['10.*']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `policy_document_invalid`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['10.*']` | `10.example.com` | DENY `target_in_deny_scope` | DENY `policy_document_invalid` | 不變 |
| V21 | `scope_deny ['*']` | `10.83.0.5` | DENY `target_in_deny_scope` | DENY `target_in_deny_scope` | 不變 |
| V21 | `scope_deny ['*']` | `10.83.0.4/30` | DENY `target_in_deny_scope` | DENY `target_in_deny_scope` | 不變 |
| V21 | `scope_deny ['*']` | `db.lab.example` | DENY `target_in_deny_scope` | DENY `target_in_deny_scope` | 不變 |
| V21 | `scope_deny ['*']` | `http://db.lab.example/` | DENY `target_in_deny_scope` | DENY `target_in_deny_scope` | 不變 |
| V21 | `scope_deny ['*']` | `http://10.83.0.5/` | DENY `target_in_deny_scope`, `target_out_of_scope` | DENY `target_in_deny_scope`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['*']` | `10.example.com` | DENY `target_in_deny_scope` | DENY `target_in_deny_scope` | 不變 |
| V21 | `scope_deny ['db.lab.example']` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['db.lab.example']` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['db.lab.example']` | `db.lab.example` | DENY `target_in_deny_scope` | DENY `target_in_deny_scope` | 不變 |
| V21 | `scope_deny ['db.lab.example']` | `http://db.lab.example/` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['db.lab.example']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['db.lab.example']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['DB.lab.example']` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['DB.lab.example']` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['DB.lab.example']` | `db.lab.example` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['DB.lab.example']` | `http://db.lab.example/` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['DB.lab.example']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['DB.lab.example']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['*.lab.example']` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['*.lab.example']` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['*.lab.example']` | `db.lab.example` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['*.lab.example']` | `http://db.lab.example/` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['*.lab.example']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['*.lab.example']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['http://db.lab.example/']` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['http://db.lab.example/']` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['http://db.lab.example/']` | `db.lab.example` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['http://db.lab.example/']` | `http://db.lab.example/` | DENY `target_in_deny_scope` | DENY `target_in_deny_scope` | 不變 |
| V21 | `scope_deny ['http://db.lab.example/']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['http://db.lab.example/']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['http://db.lab.example/admin']` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['http://db.lab.example/admin']` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['http://db.lab.example/admin']` | `db.lab.example` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['http://db.lab.example/admin']` | `http://db.lab.example/` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['http://db.lab.example/admin']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['http://db.lab.example/admin']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['http://10.83.0.5/']` | `10.83.0.5` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['http://10.83.0.5/']` | `10.83.0.4/30` | ALLOW | DENY `target_in_deny_scope` | 變嚴 |
| V21 | `scope_deny ['http://10.83.0.5/']` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['http://10.83.0.5/']` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['http://10.83.0.5/']` | `http://10.83.0.5/` | DENY `target_in_deny_scope`, `target_out_of_scope` | DENY `target_in_deny_scope`, `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['http://10.83.0.5/']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.7']` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.7']` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.7']` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.7']` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.7']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['198.51.100.7']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.0/24']` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.0/24']` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.0/24']` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.0/24']` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['198.51.100.0/24']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['198.51.100.0/24']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['other.example']` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['other.example']` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['other.example']` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['other.example']` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V21 | `scope_deny ['other.example']` | `http://10.83.0.5/` | DENY `target_out_of_scope` | DENY `target_out_of_scope` | 不變 |
| V21 | `scope_deny ['other.example']` | `10.example.com` | ALLOW | ALLOW | 不變 |
| V22 | `scope_allow ["10.83.0.0/24"]` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V22 | `scope_allow ["10.83.0.0/24"]` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V22 | `scope_allow ["10.83.0.0/16"]` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V22 | `scope_allow ["10.83.0.0/16"]` | `10.83.0.4/30` | ALLOW | ALLOW | 不變 |
| V22 | `scope_allow ["10.0.0.0/30"]` | `10.83.0.5` | ALLOW | DENY `target_not_in_allow_scope` | 變嚴 |
| V22 | `scope_allow ["10.0.0.0/30"]` | `10.83.0.4/30` | ALLOW | DENY `target_not_in_allow_scope` | 變嚴 |
| V22 | `scope_allow ["198.51.100.0/24"]` | `10.83.0.5` | ALLOW | DENY `target_not_in_allow_scope` | 變嚴 |
| V22 | `scope_allow ["198.51.100.0/24"]` | `10.83.0.4/30` | ALLOW | DENY `target_not_in_allow_scope` | 變嚴 |
| V22 | `scope_allow []` | `10.83.0.5` | ALLOW | DENY `target_not_in_allow_scope` | 變嚴 |
| V22 | `scope_allow []` | `10.83.0.4/30` | ALLOW | DENY `target_not_in_allow_scope` | 變嚴 |
| V22 | `scope_allow "10.83.0.5"` | `10.83.0.5` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V22 | `scope_allow "10.83.0.5"` | `10.83.0.4/30` | ALLOW | DENY `policy_document_invalid` | 變嚴 |
| V22 | `/8 and /16, two documents` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V22 | `/16 and another, two documents` | `10.83.0.5` | ALLOW | DENY `target_not_in_allow_scope` | 變嚴 |
| V22 | `none` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V17 | `source 'engagement_scope'` | `db.lab.example` | ALLOW | ALLOW | 不變 |
| V17 | `source 'discovery'` | `db.lab.example` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source 'approval'` | `db.lab.example` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source ''` | `db.lab.example` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source None` | `db.lab.example` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source 'engagement_scope'` | `http://db.lab.example/` | ALLOW | ALLOW | 不變 |
| V17 | `source 'discovery'` | `http://db.lab.example/` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source 'approval'` | `http://db.lab.example/` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source ''` | `http://db.lab.example/` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source None` | `http://db.lab.example/` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source 'engagement_scope'` | `https://git.example/x` | ALLOW | ALLOW | 不變 |
| V17 | `source 'discovery'` | `https://git.example/x` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source 'approval'` | `https://git.example/x` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source ''` | `https://git.example/x` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source None` | `https://git.example/x` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source 'engagement_scope'` | `lab.example` | ALLOW | ALLOW | 不變 |
| V17 | `source 'discovery'` | `lab.example` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source 'approval'` | `lab.example` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source ''` | `lab.example` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source None` | `lab.example` | ALLOW | DENY `authorization_not_resolved` | 變嚴 |
| V17 | `source 'engagement_scope'` | `10.83.0.5` | ALLOW | ALLOW | 不變 |
| V17 | `source 'discovery'` | `10.83.0.5` | DENY `target_out_of_scope` | DENY `authorization_not_resolved`, `target_out_of_scope` | 不變 |
| V17 | `source 'approval'` | `10.83.0.5` | DENY `target_out_of_scope` | DENY `authorization_not_resolved`, `target_out_of_scope` | 不變 |
| V17 | `source ''` | `10.83.0.5` | DENY `target_out_of_scope` | DENY `authorization_not_resolved`, `target_out_of_scope` | 不變 |
| V17 | `source None` | `10.83.0.5` | DENY `target_out_of_scope` | DENY `authorization_not_resolved`, `target_out_of_scope` | 不變 |

## 8. 查明的事實

- **名稱解析到被禁止的 IP：沒有任何一層依位址擋下。** 這是讀程式得到的，沒有執行。授權、`scope_deny` 與 egress proxy 都只比對名稱的文字；proxy 用 `http.client` 以名稱連線（`tool_gateway/egress_proxy.py` 的 `_origin_request`），不檢查解析出的位址。能限制它的只有 proxy 所在網路通得到哪裡。V21 的修法不關閉這一點：政策引擎刻意不做名稱解析。若要關閉，應在 proxy 連線前檢查位址，建議另立編號討論。
- **資料庫（唯讀查詢）：** `scope_allow`、`scope_deny` 與不認得的鍵只出現在 ENG-TEST- 的資料。七個影子的政策文件只有 `actions`，值都是 `ALLOW`，名稱都已登記，修補後仍合格。
- **影子的建置腳本：** 沒有用過 `scope_allow` 或 `scope_deny`。
- **只差大小寫而對不上的資料類別：** 登記檔有 84 筆 ENG-TEST- 資料寫 `pii`，而已停用的全域文件寫 `PII`。目前沒有生效中的全域 `data_deny`，所以沒有正在發生的影響。另有 3 個 engagement 是這次重現缺口時建立的測試資料。影子沒有這種情形。

## 9. 會改變的既有測試

量法：在拋棄式副本裡套用試作，單一行程跑完整套測試，再與已知的本機環境失敗（39 條）比對。結果原文：
`155 failed, 12752 passed, 27 warnings, 40 errors in 4471.16s (1:14:31)`。39 條全部仍在，**新變紅的有 156 條**。

**沒有一條是因為某個動作變成 ALLOW 而紅。** 依原因分成六類，合計 156：

| 原因 | 條數 | 在哪裡 | 動工時怎麼處理 |
|---|---|---|---|
| 測試的政策文件被新格式拒絕 | 107 | 下一張表 | 改測試資料，不放寬規則 |
| 直接組 OPA 輸入，沒有新欄位 `policy_checks`，所以 DENY | 29 | `test_plan_fit_policy.py` | 測試的共用輸入加上新欄位。這同時證明欄位缺少時是 DENY |
| 原本就 DENY，多了一個原因碼 `authorization_not_resolved` | 9 | `test_guard_planner.py` 7、`test_guard_properties.py` 1、`test_d69_obs.py` 1 | 更新預期的原因碼 |
| 變異目錄要找的那一行程式改了 | 7 | `test_d69_nc8.py`：D68-S3-o、GRD-56 到 GRD-61 | 重寫變異，並確認仍然有效 |
| 缺口測試因為缺口關閉而變紅 | 3 | V17、V21、V22 各一條 | 改成保證 |
| 三個新原因碼在介面沒有說明文字 | 1 | `test_d69_ui2.py` 的 U8 | 補上說明文字 |

**被新格式拒絕的既有測試文件（107 條變紅）**

| 測試檔 | 變紅 | 文件裡不合格的內容 |
|---|---|---|
| `test_baseline_freeze.py` | 39 | `data_deny` 用隨機名稱，含連字號，例如 `tie-<隨機碼>`；一處用沒有登記的動作 |
| `test_customer_layer_scoping.py` | 13 | `data_deny` 的 `class-<隨機碼>`；一處 `probe.<隨機碼>` |
| `test_plan_fit_policy.py` | 12 | 開關的值不是布林。兩邊都拒絕，只是錯誤訊息不同 |
| `test_global_policy_admin.py` | 11 | `data_deny` 的 `class-`、`overlay_class-`、`cli_class-` 加隨機碼 |
| `test_policy_layers.py` | 11 | `probe.action-<隨機碼>`、`action-<隨機碼>`、`PII-<隨機碼>` |
| `test_guard_policy_gaps.py` | 10 | V20 的缺口文件與 `10.83.0.*`；這些本來就是要拒絕的 |
| `test_baseline_freeze_e2e.py` | 4 | 沒有登記的動作 `freeze.<隨機碼>` |
| `test_engagement_creation.py` | 2 | 沒有登記的動作、含連字號的資料類別 |
| `test_dp15_record_mode.py` | 1 | `goal_fit_actions` 用沒有登記的 `dp15x.<隨機碼>` |
| `test_engagement_requires_baseline.py` | 1 | 含連字號的資料類別 |
| `test_merge.py` | 1 | 沒有登記的動作 `data.read` |
| `test_policy_publish_dry_run.py` | 1 | 開關與清單的型別不對。兩邊都拒絕，只是錯誤訊息不同 |
| `stateful/test_capability_lifecycle.py` | 1 | 沒有登記的動作 `destructive_action` |

另有 24 條測試的文件也不合格，但測試仍是綠的，因為它們本來就預期拒絕或沒有作用：`test_plan_fit_class_store.py` 11、`test_plan_fit_policy.py` 10、`test_dp15_record_mode.py` 2、`test_policy_publish_dry_run.py` 1。

**要注意的一點：** 這些測試多半用隨機名稱，是為了不碰到同一個資料庫裡其他測試的資料。隨機的資料類別改用底線就合格；隨機的動作名稱沒有合格的寫法，那些測試要改用已登記的動作加上自己的 engagement 或客戶來隔開。不建議為測試開一個「允許未登記動作」的後門。

## 10. 順序

（第 327 項，擁有者決定）

1. 這一批：V20、V21、V22、V17。
2. V15。
3. V6a、V6b、V25。
4. V3，接著 V13、V11、V4。
5. 最後 V18、V24、V19。

V9 另議。V23 的開關由擁有者日後決定。V25（名稱解析到被禁止或授權以外的位址）先登記在威脅模型，標明是讀程式得知，這一批不修。

動工時的流程照舊：先提交會紅的測試，再提交修補；`test_gap_V17`、`test_gap_V20*`、`test_gap_V21*`、`test_gap_V22*` 會變紅，改成保證。

## 11. 實作後的結果（第 328 項，2027-01-01）

**前後對照，正式程式重跑。** 修補前是 commit `2dcc23f`，同一支腳本在兩份程式上各跑一次。

| | 列數 | 結果 |
|---|---|---|
| 固定案例 | 224 | 95 列 ALLOW 變 DENY，2 列 HUMAN_APPROVAL 變 DENY，6 列拋例外變 DENY，121 列不變。**變寬 0** |
| 隨機文件 | 4000 | 615 組 ALLOW 變 DENY，878 組 HUMAN_APPROVAL 變 DENY，51 組拋例外變 DENY，2456 組不變。**變寬 0** |

- 固定案例比第 7 節多 22 列：`ad_domain` 與 `repo` 的目標 15 列，正式與觀察類別 7 列。
- 隨機文件加入觀察到的類別，以及 `ad_domain` 與 `repo` 的目標，所以數字與第 7 節不同。其中 411 組的正式與觀察類別只差大小寫：49 組修補後仍是 HUMAN_APPROVAL，沒有一組變成 ALLOW。

**目標是 `ad_domain` 或 `repo` 時的 `scope_deny`**

| 目標 | 禁止的內容 | 修補前 | 修補後 |
|---|---|---|---|
| `corp.lab.example` | `corp.lab.example`（完全相同） | DENY | DENY |
| `corp.lab.example` | `CORP.lab.example`（大小寫不同） | ALLOW | DENY |
| `corp.lab.example` | `*.lab.example`（上層網域與其下全部） | ALLOW | DENY |
| `corp.lab.example` | `lab.example`（沒有 `*.`，只代表一台主機） | ALLOW | ALLOW |
| `corp.lab.example` | `dc1.corp.lab.example`（網域裡的一台主機） | ALLOW | DENY |
| `https://git.example/team/x` | 完全相同的文字 | DENY | DENY |
| `https://git.example/team/x` | `https://GIT.example/team/x` | ALLOW | DENY |
| `https://git.example/team/x` | `git.example`（儲存庫的主機名） | ALLOW | DENY |
| `team/x`（不是 URL） | `team/x` | DENY | DENY（文件不合格，全部動作） |

**與設計不同的地方**

- 開關的值是 `null` 時拒絕，不當成「沒有意見」。既有測試已經固定這一點。
- 目標寫成 `::ffff:10.83.0.5`，或 IPv6 位址帶有 `%eth0` 這種區域標示時，當成原本的位址比對。文件裡這樣寫則拒絕。
- 有不合格的文件時，`EffectivePolicy.action_decision` 也回答 DENY。否則 `scripts/policy_layers.py` 會說 ALLOW，而引擎說 DENY。
- **V20h，修補時發現：** 交給 `scripts/manage_global_policy.py` 的 JSON 裡，同一個鍵寫兩次時只會留下最後一個。`{"actions": {"network.scan": "DENY"}, "actions": {}}` 的 DENY 在任何檢查之前就消失了，預演顯示的是空的 `actions`。現在拒絕。其他發布路徑接收的是程式裡的物件，不是 JSON 文字，不會有重複的鍵。
- 預演（`load_effective_policy_with`）遇到不合格的文件不拋例外，而是得到「全部 DENY」的政策，與讀取已存文件時相同。
