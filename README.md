# Self-OSINT Audit Agent

Ek mobile-friendly **Chat-based Passive OSINT & Privacy Audit Web App** (FastAPI + Docker + Optional Gemini/OpenAI/Ollama), jo aapke **Android browser** par bhi smoothly chalta hai.

> **Authorized Use Only:** Yeh tool sirf apne khud ke domains, IPs, accounts, aur authorized security audits ke liye banaya gaya hai.

## Features
- **Zero-API-Key Mode:** Bina kisi paid key ke bhi DNS, RDAP/WHOIS, `crt.sh` Subdomains, Wayback Machine, Security Headers, Shodan InternetDB, GitHub Public Footprint, aur Image EXIF Metadata check karta hai.
- **Optional AI Brain:** `.env` mein `GEMINI_API_KEY`, `OPENAI_API_KEY`, ya local `Ollama` lagane par findings ko smart Hinglish/English Remediation Roadmap mein summarize karta hai.
- **Mobile-First Chat UI:** Android Chrome ke liye responsive dark-mode Chat Interface + Photo Metadata uploader.
- **Docker + MCP Ready:** `Dockerfile`, `docker-compose.yml`, aur `mcp_config.json` included hain.

## Quick Start (Local / Codespaces)
```bash
cp .env.example .env
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Browser mein kholein: `http://localhost:8000`

## Quick Start (Docker)
```bash
cp .env.example .env
docker compose up --build
```

Poora step-by-step plan dekhne ke liye **`ROADMAP.md`** padhein.
