# 規格文件包使用說明

本包為 Kernovale Identity Module V1.0 的開發前規格基準，依據 Design Review 001–009（含 007A / 007B）與既有工程策略整理。正式 Repo 文件使用英文；此頁是交付導覽，不一定需要提交。

## 建議導入方式
1. 在 Mac mini 將 ZIP 解壓縮；先建立獨立文件分支，例如 `docs/v1-design-baseline`。
2. 比較現有 README、AGENTS.md、CLAUDE.md 與這份內容後合併，不直接覆蓋既有 Repo 的未提交變更。將 `docs/`、`specs/` 與 `.github/` 的模板合併到 Repository Root。
3. 先閱讀 `docs/PROJECT_CONTEXT.md`、`docs/DESIGN_DECISIONS.md`、`docs/ARCHITECTURE.md` 和 `specs/README.md`。Mermaid 圖在 GitHub Markdown 中可閱讀，原始文字也能隨 PR 追蹤。
4. 初次文件 PR 只提交規格；不必先建立假 CI、空的套件或資料庫 Migration。依 M0 / M1 計畫建立真正的工具鏈及 Spike，驗證後再凍結詳細 DTO / Schema。
5. 採用既有 Engineering Playbook 的 CI / Security Baseline。這次沒有實際驗證 Repo 設定，也沒有發布套件。

## 圖表
`docs/DIAGRAMS.md` 集中索引，涵蓋套件依賴、Composition Root、資料關聯、帳號生命週期、註冊/登入、OIDC、TOTP、Email Change、Session Rotation、Reauthentication、RBAC、Outbox、Worker、開發里程碑、驗收、AI 協作等。圖以 Mermaid 語法重製原來對話的設計意義，並非原始聊天畫面的截圖。

## 注意
- 001–007A 的對話細節依本次可用的已確認摘要彙整；未逐字重現原始審查。新增欄位名稱、DTO、圖上的簡化流程、Acceptance Criteria 是供 M0/M1 驗證的工程化展開，不宣稱每個細節曾被逐一核准。
- Node.js 24 LTS 為 V1.0 / V1.1 基準；安全修補仍須持續。V1.1 完成後才評估 Node.js 26。
- 本文件包尚未執行程式、Migration、測試或 ASVS 稽核；也未修改 GitHub。
