# Operations Control Center — Complete User Guide & API Key Creation Manual

A beginner-friendly, step-by-step reference covering **first-time launch**, **API key / token / OAuth creation**, **every workspace tab (Home + Tabs 1–18)**, **examples**, **copyable templates**, and **troubleshooting**.

---

## Quick Start: First-Time Launch & Restart

### Prerequisites
- Python 3.10+ installed on Windows with project dependencies installed (`pip install -r requirements.txt`).
- Working directory: `c:\Users\Admin\Documents\cloudflare-bulk-dns`

### Start the App (PowerShell)
```powershell
cd c:\Users\Admin\Documents\cloudflare-bulk-dns
python -m uvicorn main:app --host 127.0.0.1 --port 8001 --reload
```

### Verify the Server Is Running Latest Build
Open in Chrome:
```text
http://127.0.0.1:8001/api/gws/health
```
- **Expected Result:** `{"ok":true,"build":"gws-v3","json_native":true}`
- Then open **`http://127.0.0.1:8001`**.

### If Chrome Shows Old Behavior or Port `8001` Is Stuck
Run this clean restart in PowerShell (kills both parent reloader and child worker on Windows):
```powershell
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'uvicorn|main:app' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Get-NetTCPConnection -LocalPort 8001 -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }
python -m uvicorn main:app --host 127.0.0.1 --port 8001 --reload
```
Or launch on a clean fresh port (`8002`):
```powershell
python -m uvicorn main:app --host 127.0.0.1 --port 8002 --reload
```
After starting, hard-refresh Chrome with **`Ctrl + Shift + R`**.

---

## Navigation & Core Controls (Home Dashboard + Layout)

- **Top Navigation Tabs:** Switch between **`🏠 Home`** and **Tabs 1–18** at any time.
- **Mode Button (Top-Right):** Shows ☀️ in Light, 🌙 in Dark and 🌊 in Dark Blue. Click it to move to the next mode: **`Light`** → **`Dark`** → **`Dark Blue`**. Your choice is saved in browser `localStorage`.
- **Tour Guide (`🎯 Tour Guide`):** Walks first-time users through the main UI sections interactively.
- **Right-Hand Saved Account Sidebars:** Credentials saved here (Cloudflare, Dynadot, S3, Postmaster, Yahoo, SES, Google Workspace, GoDaddy, Namecheap) are persisted in local SQLite (`jobs.db`) and restored automatically across refreshes.
  - **Multi-Account Auto-Routing:** You can save **multiple Cloudflare tokens**. Cloudflare tabs search across **all saved Cloudflare accounts** automatically to match each domain's zone.
- **Built-In `📖 Guide & Keys` Drawer:** Every tab header has a **`📖 Guide & Keys`** button that jumps directly to that tab's color-coded step checklist and key instructions.

---

# Part A — API Key, Token, IAM Policy & Cookie Creation Guide

## 1. Cloudflare User API Token (or `email:GlobalAPIKey`)
- **Used in:** Tabs 1–11, 15, and 18
- **Where to Save:** Right-hand **Cloudflare Account & API Token** sidebar on Cloudflare tabs.

**Steps:**
1. Sign in at `https://dash.cloudflare.com`.
2. Click the **Profile Icon (top-right)** -> **My Profile** -> **API Tokens**.
3. Click **Create Token** -> scroll to **Create Custom Token** -> **Get started**.
4. Give the token a clear name (e.g., `OCC Bulk Automation`).
5. Under **Permissions**, click **+ Add more** and assign **all 7 exact scopes**:
   ```text
   Account Settings:Read, Registrar Domains:Edit, Zone:Read, Zone:Edit, DNS:Edit, Zone Settings:Edit, Page Rules:Edit, Cache Purge:Purge
   ```
6. **Important:** Set **Account Resources = `Include -> All accounts`** and **Zone Resources = `Include -> All zones`**.
7. Click **Continue to summary** -> **Create Token** -> **copy the token immediately** (Cloudflare shows it once).
8. **Alternative (`Global API Key`):** Go to **My Profile -> API Keys -> Global API Key -> View**, then paste into the app in `email@domain.com:GLOBAL_KEY` format.
9. Enter an **Account Label**, paste your token, and click **Save Account**.

---

## 2. Dynadot API v3 Production Key (IP Whitelisted)
- **Used in:** Tab 7 (`Dynadot -> CF`) and Tab 15 (`Auto-Renew`)
- **Where to Save:** Right-hand Dynadot sidebar (Tab 7) or **Saved Registrar Accounts** (Tab 15).

**Steps:**
1. Find your exact public IPv4 address at `https://whatismyip.com`.
2. Sign in at `https://www.dynadot.com` -> open **Tools -> API**.
3. Switch **API Access = Enabled**.
4. **Mandatory IP Whitelist:** Paste your exact public IPv4 address into **Allowed IP Addresses** and click **Save Settings**.
5. Copy the **API v3 Production Key**, paste it into Tab 7 or Tab 15, add a label, and click **Save**.
- **Troubleshooting:** If Dynadot returns `IP not authorized`, your VPN or ISP IP changed — re-check `whatismyip.com` and update **Allowed IP Addresses** in Dynadot.

---

## 3. AWS IAM Keys for Amazon S3 Static Hosting
- **Used in:** Tab 8 (`AWS S3 & CDN`) across 36 AWS regions
- **Where to Save:** Right-hand **Saved AWS S3 Hosting Account** card on Tab 8.

**Steps:**
1. Open `https://console.aws.amazon.com` -> search **IAM** -> **Users -> Create user** (e.g., `occ-s3-publisher`).
2. Select **Attach policies directly** -> check **`AmazonS3FullAccess`** -> **Next -> Create user**.
3. Open the new user -> **Security credentials -> Access keys -> Create access key**.
4. Choose **Application running outside AWS** -> confirm -> **Create access key**.
5. Copy both **Access Key ID (`AKIA...`)** and **Secret Access Key** (shown once).
6. Paste both into Tab 8's S3 card, pick your **AWS Region** (default `us-east-1`), enter a label, and click **Save**.

---

## 4. AWS IAM Keys for Amazon SES v2 & VDM Reports
- **Used in:** Tab 11 (`Amazon SES`) and Tab 17 (`SES Reports`) — shared SQLite credential store
- **Where to Save:** Right-hand **Saved AWS SES IAM Account** card (Tab 11) or **+ Add Account** (Tab 17).

**Steps:**
1. Open AWS **IAM -> Users -> Create user** (e.g., `occ-ses-bot`).
2. Under **Permissions**, either attach **`AmazonSESFullAccess`** + CloudWatch/STS/IAM permissions, or create an **Inline Policy** with this exact copyable JSON:
   ```json
   {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ses:*","cloudwatch:GetMetricData","sts:GetCallerIdentity","iam:ListAccountAliases","s3:ListBucket","s3:GetObject"],"Resource":"*"}]}
   ```
3. **For Tab 17 VDM Reports:** Open **Amazon SES Console** in your sending region -> **Virtual Deliverability Manager -> Settings** -> turn **ON Virtual Deliverability Manager** and **Engagement tracking**.
4. In IAM -> user -> **Security credentials -> Create access key** -> **Application running outside AWS** -> copy `AKIA...` Access Key & Secret Key.
5. Paste into Tab 11 or Tab 17, select the exact **AWS Region**, enter a label, and click **Save**.

---

## 5. Google Gemini API Key (Optional AI Website Builder)
- **Used in:** Tab 8 (`AWS S3 & CDN`)
- **Where to Save:** Tab 8 -> **Connect Gemini AI to Generate Website Content** input box (saved in browser `localStorage` automatically).

**Steps:**
1. Open `https://aistudio.google.com/apikey` and sign in with your Google account.
2. Click **Create API key** -> pick or create a Google Cloud project.
3. Copy the key (`AIza...` or `AQ...`).
4. In Tab 8, check **Connect Gemini AI**, paste the key, and click **Test Connection**.
5. **Important:** If **Test Connection** reports **HTTP 429 quota exhausted**, attach Billing or verify your Free-Tier quota in Google AI Studio for that project. (Local Design Engine still builds sites even without Gemini.)

---

## 6. Google Postmaster & Site Verification OAuth2 Token (`ya29...`)
- **Used in:** Tab 9 (`Postmaster DNS`)
- **Where to Save:** Right-hand **Saved Google Postmaster OAuth2 Token** card on Tab 9.

**Steps:**
1. Sign in at `https://console.cloud.google.com` -> create/select a project.
2. Go to **APIs & Services -> Library** -> enable **both**:
   - `Gmail Postmaster Tools API`
   - `Google Site Verification API`
3. Open **OAuth consent screen** -> select **External** -> fill App Name + emails -> **Important: on Test users step, click `+ Add Users` and add your Google account email** (prevents `Access blocked`).
4. Go to **Credentials -> + Create Credentials -> OAuth client ID** -> Type: **Web application** -> Authorized redirect URI:
   ```text
   https://developers.google.com/oauthplayground
   ```
5. Copy Client ID & Client Secret -> open `https://developers.google.com/oauthplayground` -> click **Gear icon (top-right)** -> check **Use your own OAuth credentials** -> paste Client ID & Secret.
6. In **Step 1**, paste these exact 2 scopes and click **Authorize APIs**:
   ```text
   https://www.googleapis.com/auth/postmaster.readonly https://www.googleapis.com/auth/siteverification
   ```
7. Click **Exchange authorization code for tokens** -> copy the `ya29...` **Access token** -> paste into Tab 9 -> click **Check Token Expiry** -> **Save**.

---

## 7. Yahoo Sender Hub Session Cookie
- **Used in:** Tab 10 (`Yahoo Sender`)
- **Where to Save:** Right-hand **Yahoo Sender Hub Session Cookie** card on Tab 10.

**Steps:**
1. Open `https://senders.yahooinc.com` in Chrome and sign in completely.
2. Press **`F12` (DevTools)** -> **Network** tab -> click **Fetch/XHR** filter.
3. Press **`F5`** to reload -> click any request under **Name** -> scroll to **Request Headers**.
4. Copy the entire value **after** `Cookie:` (do **not** include the word `Cookie:`).
5. Paste into Tab 10's Cookie input, enter a label, and click **Save**.
- **Troubleshooting:** If Yahoo returns HTTP 401 or a login redirect later, refresh `senders.yahooinc.com` in Chrome and paste a fresh Cookie header.

---

## 8. GoDaddy Production API Key & Secret
- **Used in:** Tab 15 (`Auto-Renew`)
- **Where to Save:** Tab 15 -> **Saved Registrar Accounts** -> GoDaddy.

**Steps:**
1. Open `https://developer.godaddy.com/keys` and sign in.
2. Click **Create New API Key** -> enter a name (e.g., `occ-autorenew`) -> select **Environment = `Production`** (**do NOT choose OTE/Test**).
3. Copy both **Key** and **Secret** immediately (GoDaddy shows the Secret once).
4. Paste into Tab 15, add a label, and save.
- **Note:** GoDaddy restricts Production API access by account domain count / Discount Domain Club eligibility.

---

## 9. Namecheap `ApiUser`, `ApiKey` & Whitelisted `ClientIp`
- **Used in:** Tab 15 (`Auto-Renew`)
- **Where to Save:** Tab 15 -> **Saved Registrar Accounts** -> Namecheap.

**Steps:**
1. Copy your public IPv4 address from `https://whatismyip.com`.
2. Sign in at `https://www.namecheap.com` -> **Profile -> Tools -> Business & Dev Tools -> Namecheap API Access**.
3. Toggle **API Access = ON**, copy **ApiUser** (your Namecheap username) and **ApiKey**.
4. Click **Edit** next to **Whitelisted IPs**, add your exact public IPv4 address (`ClientIp`), and save.
5. Save **ApiUser**, **ApiKey**, and **ClientIp** in Tab 15.

---

## 10. Google Workspace Admin SDK OAuth2 + Auto-Refresh (`ya29...` / `1//...`)
- **Used in:** Tab 18 (`Google Workspace`)
- **Where to Save:** Right-hand **Saved Google Workspace OAuth2 Account** card on Tab 18.

**Prerequisites (Critical):**
- **You MUST sign in with a Google Workspace Super Admin account.** Standard `@gmail.com` or non-admin Workspace users cannot add domains or create/delete users.

**Steps:**
1. Open `https://console.cloud.google.com` -> create/select a project (e.g., `gws-bulk`).
2. **APIs & Services -> Library**: search and **Enable both**:
   - `Admin SDK API`
   - `Google Site Verification API`
3. **APIs & Services -> OAuth consent screen**: choose **External** (or **Internal** if inside one org) -> fill App Name & emails -> **Important: under Test users, click `+ Add Users` and add your GWS Super Admin email.**
4. **Credentials -> + Create Credentials -> OAuth client ID** -> Type: **Web application** -> Authorized redirect URI:
   ```text
   https://developers.google.com/oauthplayground
   ```
5. Open `https://developers.google.com/oauthplayground` -> **Gear icon (top-right)** -> check **Use your own OAuth credentials** -> enter your **Client ID** and **Client Secret**.
6. Paste all **3 required scopes** into Step 1 and click **Authorize APIs** using your **GWS Super Admin** login:
   ```text
   https://www.googleapis.com/auth/admin.directory.domain https://www.googleapis.com/auth/admin.directory.user https://www.googleapis.com/auth/siteverification
   ```
7. Click **Exchange authorization code for tokens** -> copy **Access Token (`ya29...`)** AND **Refresh Token (`1//...`)**.
8. In Tab 18's right sidebar:
   - **Customer ID (`C0...`):** Leave as **`my_customer`** (never enter a Cloud Project Number like `531234...` — clicking **Check Token** auto-detects your real `C0...` Customer ID!).
   - Expand **Optional: OAuth Auto-Refresh** and paste **OAuth Client ID**, **OAuth Client Secret**, and **OAuth Refresh Token (`1//...`)** so expired `ya29...` tokens renew automatically before every batch.
   - Click **Check Token** -> verify green `Valid (...m left • Primary: ... • ID: C0...)` -> click **Save Account**.

---

## 11. Gmail App Password (Optional SMTP Delivery for Tab 17 Reports)
- **Used in:** Tab 17 (`SES Reports`) -> **⚙ Mail Setup**
- **Steps:**
  1. Open `https://myaccount.google.com` -> **Security**.
  2. Enable **2-Step Verification** if not enabled.
  3. Open **App passwords** -> create an app name (e.g., `OCC Reports`) -> copy the 16-character password.
  4. In Tab 17 -> **⚙ Mail Setup**, enter Host `smtp.gmail.com`, Port `587`, TLS checked, your Gmail address, and the 16-character App Password -> **💾 Save Mail Setup**.

---

# Part B — Step-by-Step Operations Manual (Home + Tabs 1–18)

## Tab 1: Bulk DNS
- **Prerequisites:** Saved Cloudflare API Token(s) with `Zone DNS:Edit`.
- **Steps:**
  1. Select Cloudflare account(s) (or let multi-account auto-routing find each domain's zone automatically).
  2. Optional: select a preset in **Quick DNS Presets** (`A Root`, `WWW -> {domain}`, `SPF Smart Merge`, `DMARC`, `MX`, `Multi-Delete`).
  3. Choose **Action Mode** (`replace`, `add_if_missing`, `delete`, `delete_specified`), **Record Type** (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SPF`), **Host** (`@`, `www`, `_dmarc`), **Content** (`{domain}` and `{root}` variables supported), **Proxied**, **TTL**, and optional **SSL Mode**.
  4. Paste domains (1 per line) or upload `.txt`/`.csv`, click **Clean & Deduplicate**.
  5. Optional: check **Dry-Run** to verify without changing DNS -> click **Execute Bulk DNS** (`Ctrl + Enter`).
- **Expected Result:** Live streaming results showing `PASSED` / `FAILED`, matching CF account, and DNS action per domain, plus CSV export and **Retry Failed**.

## Tab 2: CSV Import
- **Prerequisites:** Saved Cloudflare API Token(s).
- **Required CSV Header Format (Copyable):**
  ```csv
  domain,action,type,name,content,proxied,priority,ttl,ssl_mode
  example.com,replace,A,@,1.2.3.4,true,,1,flexible
  example.com,add_if_missing,TXT,@,v=spf1 include:_spf.google.com ~all,false,,1,
  ```
- **Steps:**
  1. Click **Load Sample in Editor** or **Download Sample CSV**.
  2. Either upload a `.csv`/`.txt` file OR paste rows directly in the editor.
  3. Inspect the live **CSV Preview** box for valid row counts and syntax.
  4. Check **Dry-Run** if desired -> click **Upload & Run CSV Batch**.
- **Important:** `SPF` rows automatically merge into existing `v=spf1` TXT records unless `action` is `delete`.

## Tab 3: SSL & Cache
- **Prerequisites:** Cloudflare API Token with `Zone Settings:Edit` and `Cache Purge:Purge`.
- **Steps:**
  1. Choose **SSL/TLS Mode** (`flexible` for HTTP S3 website endpoints, `full`, or `strict`).
  2. Toggle **Always Use HTTPS**, **Automatic HTTPS Rewrites**, or **Purge Everything Edge Cache**.
  3. Paste domains -> click **Apply SSL & Cache Settings**.

## Tab 4: Redirects
- **Prerequisites:** Cloudflare API Token with `Page Rules:Edit` + `Zone DNS:Edit`.
- **Steps:**
  1. Enter **Destination URL** (e.g., `https://targetbrand.com/$1` or fixed URL).
  2. Choose **301 Permanent** or **302 Temporary** and path forwarding rule.
  3. Paste source domains -> execute to create proxied DNS records + Page Rules in parallel.
- **Important:** DNS records must remain **Proxied (orange cloud)** for Cloudflare Page Rules to fire.

## Tab 5: Add Zones & NS
- **Prerequisites:** Cloudflare API Token with `Account Settings:Read` + `Zone:Edit`.
- **Steps:**
  1. Select the destination Cloudflare account on the right sidebar.
  2. Paste **root apex domains** (e.g., `mybrand.com`, no `www.` or `http://`).
  3. Click **Add Zones & Fetch Nameservers**.
- **Expected Result:** Returns each domain's assigned `*.ns.cloudflare.com` nameserver pair cleanly (and returns existing NS pairs for already-added zones).

## Tab 6: DNS Auditor
- **Prerequisites:** Cloudflare API Token (`Zone:Read` + `DNS:Read`).
- **Steps:** Choose record filter (`ALL`, `A`, `CNAME`, `MX`, `TXT`, `SPF`, `NS`), paste domains -> click **Run DNS Audit** -> click **Export CSV Backup** to save a full offline DNS snapshot before making bulk edits.

## Tab 7: Dynadot -> CF
- **Prerequisites:** IP-whitelisted Dynadot API v3 key + Cloudflare API Token.
- **Steps:** Save both keys on the right -> choose optional SSL/HTTPS defaults -> paste Dynadot domains -> execute to create Cloudflare zones and push Cloudflare nameservers directly to Dynadot via `SetNS`.

## Tab 8: AWS S3 & CDN
- **Prerequisites:** AWS S3 IAM keys (`AmazonS3FullAccess`), Cloudflare API Token, and optional Gemini API key (`AIza...` / `AQ...`).
- **Steps:**
  1. Select **S3 Operation Mode** (Deploy Website + CNAME, Upload/Replace HTML, Audit Buckets, Delete Buckets & CF DNS).
  2. Pick **Website Type** (40 curated designs or **Auto-Rotate Unique Type Per Domain**), **Industry Preset** (19 verticals), or a **Quick Custom Prompt Preset** (`[DOMAIN]` / `[BRAND]` tokens auto-replaced per domain):
     ```text
     Build a sleek conversion-focused SaaS landing page for [BRAND] ([DOMAIN]) with pricing tiers and newsletter signup.
     ```
  3. Optional AI: check **Connect Gemini AI**, paste key, click **Test Connection**.
  4. Configure **Optional Website Modules**: Newsletter Capture, Legal Pages, Email Unsubscribe Center, Cookie Consent, FAQ, Real Photos Matching the Vertical, Region Address Footer, and **Show Subscribers Count** (leave blank for none, enter exact e.g. `45000`, or range like `20000 - 60000` for unique per-domain numbers).
     - **Website Menu Buttons**: tick the menu buttons every site should have (Home, About, Services, Process, Gallery, FAQ, Contact) and optionally type a name for each (e.g. "Book Now" for Contact). An unticked button's section is left off the page too. Empty names let each site choose its own wording. Gallery shows only when the site has photos; without Contact, the call-to-action buttons open an email to the site's address. AI-made sites get the same menu.
     - **Real Photos Matching the Vertical**: each site gets photos for its detected vertical in the hero, the about section and a gallery. Choose the **Photo Source**:
       - **AI-generated, one set per vertical** (recommended): the AI connected in Tab 8 makes about 10 photos per vertical, which are saved and reused; each site gets its own mix. It works for static sites too, even when "Connect AI" is off for the page design. Image-capable providers: Google Gemini, OpenAI, xAI Grok, OpenRouter. A free-tier Gemini key cannot make images: turn on billing for the key in Google AI Studio (about $0.04 per image).
       - **AI-generated, fresh for every domain**: 4 new photos per site. Slow and costly for big batches.
       - **Free stock library**: built-in free photos (`photo_library.json`), no AI needed; a Pexels key is optional.
       - If AI photos fail, the stock library is used, and the queue's design column says why. On deploy, all photos are copied into each S3 bucket under `assets/`.
     - **Unique designs**: every static site is assembled from 8,640 layout combinations, with its own colour palette and font pair. Sites in the same batch never share a layout, so 1,000 domains give 1,000 different-looking sites.
  4b. **Upload your own website files** (instead of generating): set **Website Files to Deploy** to **Upload my own website files**, then click **Choose Folder**, **Choose Files / ZIP**, or drag a folder/ZIP onto the box.
     - **Same website on every domain**: the files go to every domain in the list. The home page must be `index.html`, either at the top or inside one top folder/ZIP (e.g. `mysite/index.html` or `dist/index.html` in a ZIP).
     - **One site per domain**: name each folder or ZIP after its domain, e.g. `brandone.com/index.html` or `brandone.com.zip`. A domain with no matching folder/ZIP is reported as failed.
     - Sub-folders (CSS, JS, images, extra pages) keep their paths in the bucket, and each file gets the right content type. Hidden files and `__MACOSX` are skipped. Limit: 300 MB per run.
     - Bucket creation, public access, Cloudflare CNAMEs and SSL settings work the same as for generated sites. The design, AI and module options are ignored in this mode.
  5. **Important Safety Rule:** Leave **Confirm Replacement** **unchecked** to skip overwriting existing live buckets; check it only when deliberately replacing existing sites.
  6. Paste domains -> click **Preview & Queue** (browse **Prev/Next** and **Desktop/Tablet/Mobile** frames) -> click **Execute Bulk S3 Action** -> verify live with **👁 View**, **↗ Live**, or **🩺 Check in Tab 16**.

## Tab 9: Postmaster DNS
- **Prerequisites:** Google OAuth2 token (`ya29...`) made in OAuth Playground with all 3 scopes:
  ```text
  https://www.googleapis.com/auth/postmaster.domain https://www.googleapis.com/auth/postmaster.readonly https://www.googleapis.com/auth/siteverification
  ```
  (enable **Gmail Postmaster Tools API** and **Google Site Verification API** in the Google Cloud project), plus a Cloudflare API Token with DNS Edit on the domains' zones.
- **Steps:**
  1. Paste the token in the **Saved Google Postmaster OAuth2 Token** card -> **⏱ Check Token Expiry** -> **Save**. The token lasts about 60 minutes.
  2. Select the Cloudflare account that holds the domains.
  3. **Verification Mode:** *Google Postmaster API v2 + CF DNS Auto-Verify* (recommended) or *Manual Google Site Verification TXT Only* (paste the `google-site-verification=...` value into Manual TXT Token).
  4. Keep **DNS Propagation Wait** at 2 seconds (raise to 5–10 if many are pending).
  5. Paste root domains or sending subdomains, one per line -> **🧹 Clean & Deduplicate**.
  6. Click **✉️ Enroll & Verify Postmaster Domains**. A live progress panel lists every domain as **⏳ Waiting** and turns each row **✅ Done** / **❌ Failed** with its message as soon as that domain finishes, with a progress bar (`12 / 50 done • ✅ 11 • ❌ 1 • ~300s left`). 6 domains run at a time; each can take up to about 2 minutes because Tab 9 keeps re-checking until Google sees the new TXT record.
  7. When the run ends, the **Live Execution Results** table appears. Click **🔁 Retry Failed** for anything still pending (wait 2–5 minutes first) and **⬇ Export Tab CSV** to keep a record.
- **Results:** *Verified & Added to Postmaster Tools* = done. *Ownership Verified (not added to Postmaster)* = the token is missing the `postmaster.domain` scope: make a new token with all 3 scopes and run again, or add the domain at postmaster.google.com (it is accepted as verified). *Google cannot see the TXT record yet* = wait and Retry Failed.

## Tab 10: Yahoo Sender
- **Prerequisites:** Active `Cookie:` string from `senders.yahooinc.com` + Cloudflare API Token.
- **Steps:** Paste Yahoo Cookie -> Save -> click **Fetch Unverified from Yahoo** -> execute to publish Yahoo `TXT` records to Cloudflare and verify.

## Tab 11: Amazon SES
- **Prerequisites:** AWS SES IAM keys (choose exact **AWS SES Region**, e.g., `us-east-1` / `us-east-2`) + Cloudflare API Token.
- **Available Modes:**
  1. **`Enroll & Configure Easy DKIM + MAIL FROM + SPF + DMARC`:** Creates SES identity, adds **3 Easy DKIM CNAMEs**, custom **MAIL FROM MX/SPF** (`mail.<domain>`), root **`include:amazonses.com` SPF**, and **`_dmarc` TXT** automatically in Cloudflare.
  2. **`Check Verification & DKIM Status Only`:** Audits verified status & DKIM state across domains.
  3. **`Delete Domains from SES`:** Deletes identities from SES **and automatically detaches any associated SES Tenants** (`delete_tenant_resource_association`) so AWS does not block deletion with `BadRequestException`. Check **Also delete SES DNS records from Cloudflare** to clean DKIM/MAIL FROM/DMARC/amazonses SPF too.
  4. **`Fetch Current SES Domains, Tenants, Config Sets & Quota`:**
     - Click **`🔍 Fetch SES Inventory`** to load account **Production vs Sandbox** status, **24h Quota**, **Max Send Rate**, **all Email Identities / Domains** (with assigned Tenant tags), **all SES Tenants**, and **all Configuration Sets**.
     - Filter by Tenant (`All Tenants`, `No Tenant Assigned`, or any Tenant), search by name, click **`📋 Copy to Domains Box`**, or check identities/tenants and click **`🗑 Delete Selected Domains`** / **`🗑 Delete Selected Tenants`** (auto-detaching resources safely).

## Tab 12: Job History
- **Prerequisites:** None (built-in SQLite `jobs.db`).
- **Steps:** Click **Refresh Jobs** -> inspect any past batch -> **Reload** results back into its workspace tab for CSV export or **Retry Failed**.

## Tab 13: API Guide Book
- **Prerequisites:** None. Search any integration key or tab (`1–18`), switch between Key Creation, All 18 Tabs, and Troubleshooting, and copy commands/JSON/scopes in one click.

## Tab 14: Convert Case & Text Studio
- **Prerequisites:** None (offline tool).
- **Steps:** Paste raw domain/text lists (25-step **Undo** supported) -> run **Clean Domains**, **Extract Emails**, **Strip Subdomains**, **Deduplicate**, **Find & Replace**, or **Compare Two Lists** (`A - B`, `Common`) -> select destination tab (`1–18`) -> click **🚀 Send & Open Tab ->**.

## Tab 15: Auto-Renew
- **Prerequisites:** Cloudflare token and/or saved Dynadot / GoDaddy / Namecheap profiles.
- **Steps:** Select registrar checkboxes & saved profiles -> pick **Enable**, **Disable**, or **Check Status** -> paste domains -> click **Apply Auto-Renew Settings**.

## Tab 16: Bulk Site Checker
- **Prerequisites:** None (live public HTTP/HTTPS/DNS/SSL probe).
- **Steps:** Paste domains/URLs -> adjust **Check Path** (`/`), **Timeout**, **Redirects**, and **Workers (`5`/`15`/`30`)** -> click **Check Websites Now** -> hover over **Website Preview** thumbnails for full live scaled previews -> filter Working/Failed, copy filtered domains, push to Tab 14, or export **CSV / Excel (`.xls`)**.

## Tab 17: SES Reports (VDM + CloudWatch + Email Delivery)
- **Prerequisites:** AWS SES IAM keys (same saved store as Tab 11) + VDM enabled in AWS SES Console + optional Gmail App Password under **⚙ Mail Setup**.
- **Steps:**
  1. Select/add AWS SES account(s) -> click **🔄 Sync AWS SES**.
  2. Pick Date Range & Report Type, or select **Report Categories** (Bounce, Transient Bounce, Delivery Delay, Open, Click, Delivery, Complaint) -> click **Generate Category Report** / **⬇ Category CSV**.
  3. Filename format: `<AccountLabel>_<OriginalAccountName>_<Date>.csv`.
  4. Select generated reports in **Account-Wise Reports History** -> preview in-browser, download ZIP, click **✉ Send via Email** (AWS SES directly or SMTP Gmail setup), or configure scheduled daily/weekly emails.

## Tab 18: Google Workspace (Bulk Domains, DNS, Users & Cleanup)
- **Prerequisites:** **Google Workspace Super Admin** OAuth2 credentials (`my_customer` + `ya29...` + optional Auto-Refresh) + Cloudflare API Token.
- **Operation Modes:**
  1. **`Full Pipeline: Add Domains + Verify + CF DNS + Create Users`:**
     - **Step 1:** Save & verify credentials in right sidebar (`Check Token` -> confirms `C0...` Customer ID + expiry).
     - **Step 2:** Select **Cloudflare DNS Bundle** (`Verify TXT`, `5 Google MX`, `Smart SPF`, `_dmarc`, optional `Add DKIM TXT Record`).
       - *DKIM Note:* Google has no API to auto-create DKIM keys — paste your key from **Google Admin -> Apps -> Gmail -> Authenticate email** (`v=DKIM1; k=rsa; p=...`, or per-domain `domain.com,v=DKIM1; k=rsa; p=...`).
     - **Step 3:** Paste Target Domains (1 per line, or `domain.com:10` to set per-domain user counts) and review **Per-Domain User Quantity**.
     - **Step 4:** Configure **Random English Name Style** (6 styles), **Email Username Format** (9 formats), **`Auto-Gen Per User`** password (**recommended — avoid reusing one static password across hundreds of accounts**), duplicate prevention, and **Make 1st User Per Domain Admin**.
     - **Step 5:** Click **✨ Generate & Preview Users** -> confirm `0 duplicates` -> adjust rows if needed -> optionally run **Dry-Run (API Check)** -> click **🚀 Execute Google Workspace Batch**.
     - **Step 6:** Track **Succeeded** vs **Failed** domain/user badges and export **Succeeded CSV / Failed CSV / All Credentials CSV**.
  2. **`Fetch & Delete Current Users in Account (Select Domains)`:**
     - Click **🔍 Fetch Current Users in Account** to load all domains and current users across the Google Workspace tenant (or check **Only fetch Target Domains listed above**).
     - Pick specific domains using **Select Domains to Delete Users From** checkboxes (or search/filter rows).
     - **Important Safety Rule:** Keep **🛡 Protect Admin Accounts (Skip Admins on Delete)** checked so you never accidentally delete Super Admin accounts.
     - Click **🗑 Delete Selected Users** -> confirm -> view per-domain deletion summary & download **Delete Report CSV**.

---

# Part C — Common Errors & Quick Troubleshooting Guide

| Tab / Service | Error Message | Cause & Exact Fix |
|---|---|---|
| **Server / Port 8001** | `HTTP 500 from older running uvicorn process` / stale API | Restart `uvicorn` cleanly after killing both parent reloader & worker on Windows, or run on `--port 8002`, and verify `http://127.0.0.1:8001/api/gws/health` returns `"build":"gws-v3"`. |
| **Tab 11 (SES Delete)** | `BadRequestException` on `DeleteEmailIdentity` | Domain was attached to an AWS SES Tenant. Update/restart server with latest `main.py` — Tab 11 now **auto-detaches SES Tenants** (`delete_tenant_resource_association`) before deleting, or use **Fetch SES Inventory** to inspect/detach tenants directly. |
| **Tab 18 (GWS OAuth)** | `Access blocked: App has not completed verification` | Add your GWS Super Admin email under Google Cloud -> **OAuth consent screen -> Test users**. |
| **Tab 18 (Customer ID)** | Wrong Customer ID (`531234...`) | Enter **`my_customer`** (never a Cloud Project Number) and click **Check Token** to auto-fill your `C0...` Customer ID. |
| **Tab 18 (Google Anti-Abuse)** | `user account creation is disallowed as we've detected some potentially abusive behavior` | Tripped Google's tenant-wide rate/abuse protection (or `Insufficient licenses`). Pause retries (Tab 18 stops automatically), check paid seats & Support in `admin.google.com`, enable **Auto-Gen Per User** passwords, and run smaller batches. |
| **Tab 7 / 15 (Dynadot)** | `IP not authorized` | Add your current public IPv4 (`whatismyip.com`) under Dynadot -> **Tools -> API -> Allowed IP Addresses**. |
| **Tab 15 (Namecheap)** | `Invalid request IP` | Match `ClientIp` to your current public IPv4 and whitelist it under Namecheap **API Access**. |
| **Tab 8 (Gemini)** | `HTTP 429` across models | Free-Tier quota exhausted or billing disabled on that Google Cloud project in AI Studio. |
| **Tab 10 (Yahoo)** | `HTTP 401` / login HTML | Chrome session cookie expired — sign in to `senders.yahooinc.com` again and paste a new `Cookie:` header. |
