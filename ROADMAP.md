# Self-OSINT & Digital Privacy Roadmap

Yeh roadmap step-by-step batata hai ki is repo ko **GitHub -> Cloud/Docker Server -> Android Chat UI** tak kaise le jana hai aur phir apna data safe kaise karna hai.

---

## Phase 1: GitHub Repo Push (Code Ready Karna)
1. Is folder (`self-osint-agent/`) ko apne GitHub account par ek private/public repository mein push karein:
   ```bash
   cd self-osint-agent
   git init
   git add .
   git commit -m "Initial Self-OSINT Audit Agent"
   git branch -M main
   git remote add origin https://github.com/<YOUR_USERNAME>/self-osint-agent.git
   git push -u origin main
   ```
2. `.env` file ko kabhi GitHub par push na karein (sirf `.env.example` push karein).

---

## Phase 2: Server Chalana (3 Options — Apne Hisaab se Chunein)

### Option A: GitHub Codespaces (Android Browser se Bina PC ke Chalane ke liye)
1. Apne GitHub repo par jayein -> **Code** -> **Codespaces** -> **Create codespace on main**.
2. Terminal mein run karein:
   ```bash
   pip install -r requirements.txt
   uvicorn app.main:app --host 0.0.0.0 --port 8000
   ```
3. Codespaces ke **Ports** tab mein Port `8000` ka link kholein — aapka **Chat Web App** Android Chrome mein chal jayega!

### Option B: Docker / VPS Server (24x7 Heavy Tools + `sherlock` / `holehe` ke saath)
1. `.env.example` ko `.env` mein copy karke optional keys (`GEMINI_API_KEY`, etc.) bharein.
2. Run karein:
   ```bash
   docker compose up -d --build
   ```
3. Server `http://<SERVER_IP>:8000` par live ho jayega.

### Option C: Desktop MCP Client (`5ire` / `Claude Desktop` / `Cursor`)
Agar aapko heavier external OSINT MCP servers (`OpenOSINT`, `osint-mcp-server`, `osint-toolbox-mcp`) bhi chalane hain, toh repo mein di gayi `mcp_config.json` file ko apne client ki MCP config mein paste karein.

---

## Phase 3: Chat UI mein Kaise Use Karein?
Android Chrome mein Chat UI khol kar aap yeh inputs de sakte ho:
1. **Domain:** `mywebsite.com` -> DNS, RDAP/WHOIS, `crt.sh` subdomains, Wayback Machine, Security Headers, Primary IP intel.
2. **URL:** `https://mywebsite.com` -> HTTP Security headers + domain passive checks.
3. **IP:** `203.0.113.10` -> Shodan InternetDB (free ports/CVEs) + GeoIP.
4. **Username:** `@your_handle` -> Public GitHub footprint check.
5. **Photo Upload:** Koi bhi photo select karein -> EXIF & GPS location exposure check.

---

## Phase 4: Data Gayab / Safe Karne ka Action Plan
1. **WHOIS Privacy:** Agar RDAP mein naam/email/phone dikhe, registrar par WHOIS Privacy ON karein.
2. **Email Breaches & Old Accounts:** `haveibeenpwned.com`, `epieos.com`, aur `whatsmyname.app` par check karke purane unused accounts delete karein.
3. **Google Search Removal:** Apna phone/address Google Search se hatwane ke liye Google **"Results about you"** use karein.
4. **Photo Privacy:** Upload se pehle EXIF/GPS metadata strip karein.
5. **GitHub Secrets:** Purani commits mein galti se gayi API keys rotate/revoke karein.
