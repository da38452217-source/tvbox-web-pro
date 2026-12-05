# Web TVBox 影視中心（完整部署指南）

本專案已整合：
1. **最高權限管理後台 (`/admin`)**：批次產生永久 / 一年期金鑰、即時停用與恢復、**單機綁定與 Reset 解綁**（保留原到期日）。
2. **隱藏訊號源系統**：訊號源完全不進 GitHub，且前端 F12 開發者工具永遠看不到真實站點網址。
3. **省流設計**：影片畫面切片（`.ts`）由使用者手機直連片源，Render 僅傳輸極小的純文字清單。
4. **防休眠接口 (`/ping`)**：不查資料庫、回傳極小 `OK`。
5. **獨立換源引擎**：自動換源後只切換當前影片的播放源並續播集數與秒數，**完全不動下方影片列表與原選站點**。
6. **AI 短劇直式全螢幕**：進度條旁新增「📱 直式」全螢幕按鈕，手機鎖直向不翻轉、電腦黑底 9:16 置中滿高，並自動偵測直式短劇亮燈提示。

---

## 第一步：申請免費雲端資料庫（MongoDB Atlas）
> Render 免費方案重啟會清空本機硬碟，所以金鑰與隱藏訊號源必須存在免費雲端資料庫。

1. 前往 [MongoDB Atlas](https://www.mongodb.com/atlas) 註冊免費帳號，建立一個 **M0 Free** 叢集。
2. 在左側 **Database Access** 新增一個資料庫帳號密碼（例如 `tvboxuser` / `你的密碼`）。
3. 在左側 **Network Access** 點擊 Add IP Address，選擇 **Allow Access from Anywhere (`0.0.0.0/0`)**。
4. 回到 Database 點擊 **Connect -> Drivers**，複製連線字串（格式像 `mongodb+srv://tvboxuser:<password>@cluster0.xxxxx.mongodb.net/tvbox?retryWrites=true&w=majority`），把 `<password>` 換成你剛設的密碼。

---

## 第二步：上傳程式碼到 GitHub
將本資料夾內的檔案推上你的 GitHub 儲存庫。
> `.gitignore` 已自動排除 `*.txt`、`data/`、`.env`，**千萬不要把 `20260218.txt` 上傳到 GitHub**。

---

## 第三步：在 Render 部署並設定環境變數
1. 到 [Render](https://render.com/) 建立新的 **Web Service**，連結你的 GitHub 儲存庫。
2. Build Command 填：`npm install`；Start Command 填：`npm start`。
3. 點擊左側 **Environment**，新增以下 **Environment Variables**：
   - `ADMIN_USER`：你的最高管理者帳號（例如 `boss`）
   - `ADMIN_PASS`：你的最高管理者密碼（請設強密碼）
   - `JWT_SECRET`：隨便打一串 32 字元以上的隨機亂碼
   - `MONGODB_URI`：第一步複製的 MongoDB 連線字串
4. （可選）你也可以在 Render 的 **Secret Files** 新增檔案 `/etc/secrets/20260218.txt` 貼上訊號源，或直接跳到第四步在網頁後台一鍵上傳。

---

## 第四步：登入後台匯入訊號源 & 產生金鑰
1. 部署完成後，打開 `https://你的Render網址/admin`，用 `ADMIN_USER` / `ADMIN_PASS` 登入。
2. 點擊 **「📡 隱藏訊號源管理」** 分頁，上傳你的 `20260218.txt`，按下 **「💾 儲存並立即套用」**（即刻存入 MongoDB，以後隨時可改、免重啟 Render）。
3. 切回 **「🔑 金鑰與裝置管理」**，直接按 **「⚡ 一鍵產生 20 組永久金鑰」** 與 **「⚡ 一鍵產生 30 組一年金鑰」**，複製發放給使用者即可！

---

## 第五步：設定免費防休眠（每 10 分鐘自動喚醒）
1. 前往 [cron-job.org](https://cron-job.org/)（免費註冊）。
2. 建立一個新的 Cronjob：
   - URL：`https://你的Render網址/ping`
   - 執行頻率：每 **10 分鐘** 一次
3. 儲存後即可 24 小時保持 Render 清醒（請確保該 Render 免費帳號只跑這 1 個專案，才不會超過每月 750 小時免費額度）。
