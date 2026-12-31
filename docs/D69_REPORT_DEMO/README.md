# 示範報告（D69-REPORT，規則表 findings-rules v2）

這是示範，不是任何客戶或任何影子的結果。

- **資料**：實驗室資料。目標是自建的測試容器，engagement 是 `ENG-TEST-c2386be05d74`（客戶 `CUST-TEST`）。
- **角色**：規劃者、執行者與審查者都是腳本，照寫好的內容回答。**沒有呼叫模型**。
- **產生的 commit**：`4592b5ec7c2fc1825ccfe6b9d53d0a82e84cc515`。
- **產生的指令**（`<…>` 是 repo 以外的新目錄；腳本拒絕輸出到 repo 裡）：

  ```
  python scripts/write_findings_report.py ENG-TEST-c2386be05d74 --out <目錄一>
  python scripts/write_findings_report.py ENG-TEST-c2386be05d74 --out <目錄二> --lang en
  ```

- **放進這裡的方式**：人工複製，內容沒有改過。複製前搜尋過私鑰、token、密碼、郵件位址與本機路徑，沒有找到。
- **重新產生**：需要當時那台機器的資料庫與證據檔，只有這個 repo 不能重做。

| 檔案 | 內容 |
|---|---|
| `findings.zh.md` | 中文報告 |
| `findings.en.md` | 英文報告 |
| `findings.json` | 同一份內容的資料（兩次產生的 JSON 逐位元組相同，只放一份） |
