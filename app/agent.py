import json
import os
import re
from typing import Any, Dict, Optional

import httpx

from app.osint_tools import run_full_passive_audit

URL_IN_TEXT_RE = re.compile(r"https?://[^\s,]+", re.IGNORECASE)
EMAIL_IN_TEXT_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}")
PHONE_IN_TEXT_RE = re.compile(r"\+?[0-9][0-9\s\-().]{7,18}[0-9]")
IP_IN_TEXT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_IN_TEXT_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
)
HANDLE_IN_TEXT_RE = re.compile(r"@([a-zA-Z0-9][a-zA-Z0-9-]{0,38})")


def extract_target_from_message(message: str) -> Optional[str]:
    text = message.strip()
    if not text:
        return None

    m_url = URL_IN_TEXT_RE.search(text)
    if m_url:
        return m_url.group(0).rstrip(".,;)")

    m_email = EMAIL_IN_TEXT_RE.search(text)
    if m_email:
        return m_email.group(0)

    m_ip = IP_IN_TEXT_RE.search(text)
    if m_ip:
        return m_ip.group(0)

    m_phone = PHONE_IN_TEXT_RE.search(text)
    if m_phone:
        return m_phone.group(0).strip()

    m_dom = DOMAIN_IN_TEXT_RE.search(text)
    if m_dom:
        return m_dom.group(0).lower()

    m_handle = HANDLE_IN_TEXT_RE.search(text)
    if m_handle:
        return m_handle.group(1)

    tokens = text.split()
    non_targets = {"hi", "hello", "hey", "help", "namaste", "start", "menu", "ok", "okay", "thanks", "thankyou", "test", "status"}
    if len(tokens) == 1 and tokens[0].lower() not in non_targets and re.match(r"^[a-zA-Z0-9-]{2,39}$", tokens[0]):
        return tokens[0]

    return None


def format_builtin_roadmap(audit: Dict[str, Any]) -> str:
    info = audit["detected_input"]
    findings = audit["findings"]
    roadmap = audit["remediation_roadmap"]

    lines = [
        f"### Self-OSINT Audit Result: `{info['target']}` (`{info['type']}`)",
        "",
        "#### 1. Remediation & Privacy Roadmap",
    ]
    for idx, step in enumerate(roadmap, start=1):
        lines.append(
            f"{idx}. **[{step['priority']}] {step['area']}** — {step['finding']}\n"
            f"   - **Action:** {step['action']}"
        )

    lines.append("")
    lines.append("#### 2. Key Technical Findings")

    if "dns" in findings:
        recs = findings["dns"].get("records", {})
        lines.append(f"- **DNS Records:** A={recs.get('A', [])}, MX={recs.get('MX', [])}, NS={recs.get('NS', [])}")
    if "crtsh_subdomains" in findings:
        crt = findings["crtsh_subdomains"]
        lines.append(
            f"- **Subdomains (crt.sh):** {crt.get('total_unique_subdomains', 0)} found "
            f"(sample: {', '.join(crt.get('subdomains_sample', [])[:8]) or 'none'})"
        )
    if "wayback_machine" in findings:
        wb = findings["wayback_machine"]
        lines.append(f"- **Wayback Machine:** {wb.get('snapshots_found', 0)} archived URLs found")
    if "security_headers" in findings:
        sh = findings["security_headers"]
        lines.append(f"- **Missing Security Headers:** {', '.join(sh.get('missing_headers', [])) or 'None'}")
    if "tls_certificate" in findings:
        tls = findings["tls_certificate"]
        if tls.get("error"):
            lines.append(f"- **TLS/SSL:** Error ({tls.get('error')})")
        else:
            lines.append(
                f"- **TLS/SSL:** {tls.get('tls_version')} | Issuer: {tls.get('issuer')} | "
                f"Days Left: {tls.get('days_remaining')}"
            )
    if "primary_ip_intel" in findings or "ip_intel" in findings:
        ip_data = findings.get("primary_ip_intel") or findings.get("ip_intel") or {}
        sdb = ip_data.get("shodan_internetdb", {})
        lines.append(f"- **Shodan InternetDB:** ports={sdb.get('ports', [])}, vulns={sdb.get('vulns', [])}")
    if "email_audit" in findings:
        em = findings["email_audit"]
        lines.append(
            f"- **Email Domain Auth:** MX={em.get('mx_configured')}, "
            f"SPF={em.get('email_auth_summary', {}).get('spf_configured')}, "
            f"DMARC={em.get('email_auth_summary', {}).get('dmarc_configured')}"
        )
        lines.append(f"- **Gravatar Public Profile:** {em.get('gravatar_public_profile')}")
        lines.append(f"- **HIBP Breach Check:** {em.get('hibp_breach_check')}")
    if "phone_metadata" in findings:
        ph = findings["phone_metadata"]
        lines.append(
            f"- **Phone Metadata:** E164={ph.get('e164')}, Valid={ph.get('valid_number')}, "
            f"Region={ph.get('region')}, Carrier={ph.get('carrier')}, Type={ph.get('line_type')}"
        )
    if "github_footprint" in findings:
        gh = findings["github_footprint"]
        if gh.get("found"):
            p = gh.get("profile", {})
            lines.append(
                f"- **GitHub Profile:** {p.get('html_url')} | Public Repos: {p.get('public_repos')} | Bio: {p.get('bio')}"
            )
        else:
            lines.append("- **GitHub Profile:** Is username par koi public GitHub account nahi mila.")

    return "\n".join(lines)


async def summarize_with_llm(user_message: str, audit: Dict[str, Any]) -> Optional[str]:
    provider = os.getenv("LLM_PROVIDER", "auto").strip().lower()
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()

    if provider == "auto":
        if gemini_key:
            provider = "gemini"
        elif openai_key:
            provider = "openai"
        else:
            return None

    system_prompt = (
        "You are a defensive Self-OSINT & Digital Privacy Audit Assistant. "
        "Explain the passive OSINT findings in simple Hinglish/English and give a clear step-by-step "
        "Remediation Roadmap so the user can secure or remove their exposed data. "
        "Only rely on the provided tool output JSON."
    )
    user_content = f"User request: {user_message}\n\nPassive Audit JSON:\n{json.dumps(audit, indent=2)[:12000]}"

    try:
        if provider == "gemini" and gemini_key:
            gemini_model = os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip()
            url = (
                "https://generativelanguage.googleapis.com/v1beta/models/"
                f"{gemini_model}:generateContent?key={gemini_key}"
            )
            payload = {
                "contents": [{"parts": [{"text": f"{system_prompt}\n\n{user_content}"}]}]
            }
            async with httpx.AsyncClient(timeout=30.0) as client:
                r = await client.post(url, json=payload)
                if r.status_code == 200:
                    data = r.json()
                    return data["candidates"][0]["content"]["parts"][0]["text"]

        if provider == "openai" and openai_key:
            payload = {
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content},
                ],
            }
            async with httpx.AsyncClient(timeout=30.0) as client:
                r = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {openai_key}"},
                    json=payload,
                )
                if r.status_code == 200:
                    return r.json()["choices"][0]["message"]["content"]

        if provider == "ollama":
            base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
            model = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
            payload = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content},
                ],
                "stream": False,
            }
            async with httpx.AsyncClient(timeout=45.0) as client:
                r = await client.post(f"{base_url}/api/chat", json=payload)
                if r.status_code == 200:
                    return r.json()["message"]["content"]
    except Exception:
        return None

    return None


async def handle_chat_message(message: str) -> Dict[str, Any]:
    target = extract_target_from_message(message)
    if not target:
        return {
            "reply": (
                "Bhai, mujhe koi **Domain** (`example.com`), **URL** (`https://example.com`), "
                "**Email** (`you@domain.com`), **Phone** (`+91...`), **IP** (`8.8.8.8`), ya **@username** do — "
                "main uspar passive OSINT audit karke poora **Privacy & Remediation Roadmap** bana dunga!\n\n"
                "*(Agar photo ka hidden GPS/camera metadata check karna hai toh neeche **Photo** button use karein.)*"
            ),
            "audit": None,
        }

    audit = await run_full_passive_audit(target)
    llm_reply = await summarize_with_llm(message, audit)
    reply = llm_reply or format_builtin_roadmap(audit)
    return {"reply": reply, "audit": audit}
