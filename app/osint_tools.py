import asyncio
import datetime
import hashlib
import ipaddress
import io
import os
import re
import socket
import ssl
from typing import Any, Dict, List
from urllib.parse import urlparse

import dns.resolver
import httpx
import phonenumbers
from phonenumbers import carrier, geocoder, timezone as pn_timezone
from PIL import ExifTags, Image

HTTP_TIMEOUT = 15.0
USER_AGENT = "SelfOSINT-AuditAgent/1.0 (Authorized Self-Audit)"

EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s\-().]{6,18}[0-9]$")
DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
GITHUB_USER_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,38})$")


def detect_target_type(raw_target: str) -> Dict[str, str]:
    target = raw_target.strip()
    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        host = (parsed.hostname or "").lower()
        return {"type": "url", "target": target, "host": host}

    if EMAIL_RE.match(target):
        domain_part = target.split("@", 1)[1].lower()
        return {"type": "email", "target": target.lower(), "host": domain_part}

    if PHONE_RE.match(target):
        return {"type": "phone", "target": target, "host": ""}

    try:
        ipaddress.ip_address(target)
        return {"type": "ip", "target": target, "host": target}
    except ValueError:
        pass

    lower = target.lower()
    if DOMAIN_RE.match(lower):
        return {"type": "domain", "target": lower, "host": lower}

    clean_user = target.lstrip("@")
    if GITHUB_USER_RE.match(clean_user):
        return {"type": "username", "target": clean_user, "host": ""}

    return {"type": "unknown", "target": target, "host": ""}


async def check_dns(domain: str) -> Dict[str, Any]:
    """Query DNS records (A, AAAA, MX, NS, TXT, DMARC) using dnspython."""
    record_types = ["A", "AAAA", "MX", "NS", "TXT"]
    results: Dict[str, List[str]] = {}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5.0
    resolver.lifetime = 8.0

    def _query(name: str, rtype: str) -> List[str]:
        try:
            answers = resolver.resolve(name, rtype)
            return [str(r).strip('"') for r in answers]
        except Exception:
            return []

    for rtype in record_types:
        vals = await asyncio.to_thread(_query, domain, rtype)
        if vals:
            results[rtype] = vals

    dmarc = await asyncio.to_thread(_query, f"_dmarc.{domain}", "TXT")
    if dmarc:
        results["DMARC"] = dmarc

    has_spf = any("v=spf1" in t.lower() for t in results.get("TXT", []))
    has_dmarc = any("v=dmarc1" in t.lower() for t in results.get("DMARC", []))

    return {
        "tool": "dns_lookup",
        "domain": domain,
        "records": results,
        "email_auth_summary": {
            "spf_configured": has_spf,
            "dmarc_configured": has_dmarc,
        },
    }


async def check_rdap_whois(domain: str) -> Dict[str, Any]:
    """Fetch public RDAP registration details to check if personal info is exposed."""
    url = f"https://rdap.org/domain/{domain}"
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": USER_AGENT})
            if resp.status_code != 200:
                return {"tool": "rdap_whois", "domain": domain, "status": f"HTTP {resp.status_code}"}
            data = resp.json()

        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if e.get("eventAction")}
        nameservers = [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")]

        exposed_entities = []
        for ent in data.get("entities", []):
            roles = ent.get("roles", [])
            vcard = ent.get("vcardArray", [None, []])[1] if isinstance(ent.get("vcardArray"), list) else []
            fields = {}
            for item in vcard:
                if isinstance(item, list) and len(item) >= 4:
                    key = item[0]
                    val = item[3]
                    if key in ("fn", "org", "email", "tel", "adr") and val:
                        fields[key] = val
            if fields:
                exposed_entities.append({"roles": roles, "fields": fields})

        return {
            "tool": "rdap_whois",
            "domain": domain,
            "ldhName": data.get("ldhName"),
            "status": data.get("status", []),
            "events": events,
            "nameservers": nameservers,
            "public_contact_entities": exposed_entities,
        }
    except Exception as exc:
        return {"tool": "rdap_whois", "domain": domain, "error": str(exc)}


async def check_crtsh_subdomains(domain: str) -> Dict[str, Any]:
    """Query crt.sh Certificate Transparency logs for public subdomains."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.get(url, headers={"User-Agent": USER_AGENT})
            if resp.status_code != 200:
                return {"tool": "crtsh_subdomains", "domain": domain, "status": f"HTTP {resp.status_code}"}
            rows = resp.json()

        subdomains = set()
        for row in rows:
            name_val = row.get("name_value", "")
            for line in name_val.splitlines():
                cleaned = line.strip().lower().lstrip("*.")
                if cleaned.endswith(domain) and cleaned not in subdomains:
                    subdomains.add(cleaned)

        sorted_subs = sorted(subdomains)
        return {
            "tool": "crtsh_subdomains",
            "domain": domain,
            "total_unique_subdomains": len(sorted_subs),
            "subdomains_sample": sorted_subs[:40],
        }
    except Exception as exc:
        return {"tool": "crtsh_subdomains", "domain": domain, "error": str(exc)}


async def check_wayback_snapshots(domain: str) -> Dict[str, Any]:
    """Check Wayback Machine CDX API for archived snapshots of a domain."""
    url = (
        f"https://web.archive.org/cdx/search/cdx"
        f"?url={domain}/*&output=json&limit=20&fl=timestamp,original,statuscode&collapse=urlkey"
    )
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            resp = await client.get(url, headers={"User-Agent": USER_AGENT})
            if resp.status_code != 200:
                return {"tool": "wayback_machine", "domain": domain, "status": f"HTTP {resp.status_code}"}
            rows = resp.json()

        if not rows or len(rows) <= 1:
            return {"tool": "wayback_machine", "domain": domain, "snapshots_found": 0, "samples": []}

        samples = [
            {"timestamp": r[0], "url": r[1], "status": r[2]}
            for r in rows[1:16]
            if len(r) >= 3
        ]
        return {
            "tool": "wayback_machine",
            "domain": domain,
            "snapshots_found": len(rows) - 1,
            "samples": samples,
        }
    except Exception as exc:
        return {"tool": "wayback_machine", "domain": domain, "error": str(exc)}


async def check_tls_certificate(host: str) -> Dict[str, Any]:
    """Inspect TLS/SSL certificate issuer, expiry, protocol version, and SANs."""
    def _inspect() -> Dict[str, Any]:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()

        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        not_after = cert.get("notAfter")
        days_left = None
        if not_after:
            exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (exp - datetime.datetime.utcnow()).days

        san_list = [val for kind, val in cert.get("subjectAltName", []) if kind == "DNS"]
        return {
            "tool": "tls_certificate",
            "host": host,
            "tls_version": tls_version,
            "common_name": subject.get("commonName"),
            "issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "expires_on": not_after,
            "days_remaining": days_left,
            "san_count": len(san_list),
            "san_sample": san_list[:15],
        }

    try:
        return await asyncio.to_thread(_inspect)
    except Exception as exc:
        return {"tool": "tls_certificate", "host": host, "error": str(exc)}


async def check_security_headers(url: str) -> Dict[str, Any]:
    """Check basic HTTP security headers on a URL."""
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    expected = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
    ]
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": USER_AGENT})
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        present = {h: headers_lower[h] for h in expected if h in headers_lower}
        missing = [h for h in expected if h not in headers_lower]
        return {
            "tool": "security_headers",
            "url": str(resp.url),
            "status_code": resp.status_code,
            "server_header": headers_lower.get("server"),
            "present_headers": present,
            "missing_headers": missing,
        }
    except Exception as exc:
        return {"tool": "security_headers", "url": url, "error": str(exc)}


async def check_ip_internetdb(ip: str) -> Dict[str, Any]:
    """Query Shodan's free InternetDB API (no API key required) + GeoIP lookup."""
    results: Dict[str, Any] = {"tool": "ip_passive_intel", "ip": ip}
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
        try:
            r1 = await client.get(f"https://internetdb.shodan.io/{ip}", headers={"User-Agent": USER_AGENT})
            if r1.status_code == 200:
                results["shodan_internetdb"] = r1.json()
            else:
                results["shodan_internetdb"] = {"status": f"HTTP {r1.status_code}"}
        except Exception as exc:
            results["shodan_internetdb"] = {"error": str(exc)}

        try:
            r2 = await client.get(f"https://ipinfo.io/{ip}/json", headers={"User-Agent": USER_AGENT})
            if r2.status_code == 200:
                results["ipinfo"] = r2.json()
        except Exception:
            pass

    return results


async def check_github_footprint(username: str) -> Dict[str, Any]:
    """Check public GitHub user profile and public repositories via official REST API."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    gh_token = os.getenv("GITHUB_TOKEN", "").strip()
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            u_resp = await client.get(f"https://api.github.com/users/{username}", headers=headers)
            if u_resp.status_code == 404:
                return {"tool": "github_footprint", "username": username, "found": False}
            if u_resp.status_code != 200:
                return {"tool": "github_footprint", "username": username, "status": f"HTTP {u_resp.status_code}"}
            user_data = u_resp.json()

            r_resp = await client.get(
                f"https://api.github.com/users/{username}/repos?sort=updated&per_page=10",
                headers=headers,
            )
            repos = []
            if r_resp.status_code == 200:
                for repo in r_resp.json():
                    repos.append({
                        "name": repo.get("name"),
                        "html_url": repo.get("html_url"),
                        "language": repo.get("language"),
                        "updated_at": repo.get("updated_at"),
                    })

        return {
            "tool": "github_footprint",
            "username": username,
            "found": True,
            "profile": {
                "name": user_data.get("name"),
                "bio": user_data.get("bio"),
                "blog": user_data.get("blog"),
                "location": user_data.get("location"),
                "public_repos": user_data.get("public_repos"),
                "followers": user_data.get("followers"),
                "html_url": user_data.get("html_url"),
            },
            "recent_public_repos": repos,
        }
    except Exception as exc:
        return {"tool": "github_footprint", "username": username, "error": str(exc)}


async def check_email_passive(email: str) -> Dict[str, Any]:
    """Passive email audit: domain MX/SPF/DMARC, Gravatar public presence, optional HIBP."""
    local_part, domain = email.split("@", 1)
    dns_info = await check_dns(domain)
    mx_records = dns_info.get("records", {}).get("MX", [])

    md5_hash = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    gravatar_url = f"https://www.gravatar.com/avatar/{md5_hash}?d=404"
    gravatar_exists = False
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            g_resp = await client.get(gravatar_url, headers={"User-Agent": USER_AGENT})
            gravatar_exists = g_resp.status_code == 200
    except Exception:
        pass

    hibp_result: Dict[str, Any] = {"checked": False, "note": "HIBP_API_KEY not configured (check manually at haveibeenpwned.com)"}
    hibp_key = os.getenv("HIBP_API_KEY", "").strip()
    if hibp_key:
        try:
            async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
                h_resp = await client.get(
                    f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
                    headers={"hibp-api-key": hibp_key, "user-agent": USER_AGENT},
                )
                if h_resp.status_code == 200:
                    breaches = [b.get("Name") for b in h_resp.json()]
                    hibp_result = {"checked": True, "breaches_count": len(breaches), "breaches": breaches}
                elif h_resp.status_code == 404:
                    hibp_result = {"checked": True, "breaches_count": 0, "breaches": []}
                else:
                    hibp_result = {"checked": False, "status": f"HTTP {h_resp.status_code}"}
        except Exception as exc:
            hibp_result = {"checked": False, "error": str(exc)}

    return {
        "tool": "email_passive_audit",
        "email_masked": f"{local_part[:2]}***@{domain}",
        "domain": domain,
        "mx_configured": len(mx_records) > 0,
        "mx_records": mx_records,
        "email_auth_summary": dns_info.get("email_auth_summary", {}),
        "gravatar_public_profile": gravatar_exists,
        "hibp_breach_check": hibp_result,
    }


def check_phone_passive(raw_phone: str) -> Dict[str, Any]:
    """Passive phone numbering-plan metadata using phonenumbers (carrier, region, timezone, type)."""
    try:
        parsed = phonenumbers.parse(raw_phone, "IN" if not raw_phone.strip().startswith("+") else None)
        is_valid = phonenumbers.is_valid_number(parsed)
        is_possible = phonenumbers.is_possible_number(parsed)
        num_type_code = phonenumbers.number_type(parsed)
        type_map = {
            phonenumbers.PhoneNumberType.MOBILE: "MOBILE",
            phonenumbers.PhoneNumberType.FIXED_LINE: "FIXED_LINE",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
            phonenumbers.PhoneNumberType.VOIP: "VOIP",
            phonenumbers.PhoneNumberType.TOLL_FREE: "TOLL_FREE",
        }
        return {
            "tool": "phone_passive_metadata",
            "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            "valid_number": is_valid,
            "possible_number": is_possible,
            "country_code": parsed.country_code,
            "region": geocoder.description_for_number(parsed, "en") or "Unknown",
            "carrier": carrier.name_for_number(parsed, "en") or "Unknown",
            "timezones": list(pn_timezone.time_zones_for_number(parsed)),
            "line_type": type_map.get(num_type_code, "OTHER"),
        }
    except Exception as exc:
        return {"tool": "phone_passive_metadata", "input": raw_phone, "error": str(exc)}


def inspect_image_metadata(file_bytes: bytes, filename: str = "upload.jpg") -> Dict[str, Any]:
    """Inspect EXIF metadata in an uploaded image to see if device/GPS info is exposed."""
    try:
        img = Image.open(io.BytesIO(file_bytes))
        exif_raw = img.getexif()
        parsed_exif: Dict[str, Any] = {}
        has_gps = False

        if exif_raw:
            for tag_id, value in exif_raw.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                if "GPS" in str(tag_name).upper():
                    has_gps = True
                if isinstance(value, bytes):
                    continue
                parsed_exif[str(tag_name)] = str(value)[:200]

        return {
            "tool": "image_metadata_inspector",
            "filename": filename,
            "format": img.format,
            "size": f"{img.width}x{img.height}",
            "exif_fields_count": len(parsed_exif),
            "gps_tag_detected": has_gps,
            "exif_sample": dict(list(parsed_exif.items())[:20]),
        }
    except Exception as exc:
        return {"tool": "image_metadata_inspector", "filename": filename, "error": str(exc)}


def build_remediation_roadmap(target_info: Dict[str, str], findings: Dict[str, Any]) -> List[Dict[str, str]]:
    """Create an actionable privacy & defensive remediation roadmap from passive findings."""
    roadmap: List[Dict[str, str]] = []
    ttype = target_info["type"]

    if ttype in ("domain", "url"):
        rdap = findings.get("rdap_whois", {})
        exposed_personal_rdap = [
            ent for ent in rdap.get("public_contact_entities", [])
            if any(role in ("registrant", "administrative", "technical", "billing") for role in ent.get("roles", []))
        ]
        if exposed_personal_rdap:
            roadmap.append({
                "priority": "HIGH",
                "area": "WHOIS / RDAP Personal Info",
                "finding": "Domain registration records mein registrant/contact fields public dikh rahe hain.",
                "action": "Apne domain registrar dashboard par 'WHOIS Privacy Protection' ON karein.",
            })

        dns_res = findings.get("dns", {})
        email_auth = dns_res.get("email_auth_summary", {})
        if dns_res and (not email_auth.get("spf_configured") or not email_auth.get("dmarc_configured")):
            roadmap.append({
                "priority": "MEDIUM",
                "area": "Email Spoofing Protection (SPF / DMARC)",
                "finding": f"SPF={email_auth.get('spf_configured')}, DMARC={email_auth.get('dmarc_configured')}",
                "action": "DNS TXT records mein SPF aur _dmarc policy add karein taaki koi aapke domain se fake email na bhej sake.",
            })

        headers = findings.get("security_headers", {})
        missing_h = headers.get("missing_headers", [])
        if missing_h:
            roadmap.append({
                "priority": "MEDIUM",
                "area": "Web Security Headers",
                "finding": f"Missing headers: {', '.join(missing_h)}",
                "action": "Web server / Vercel / Cloudflare config mein HSTS, CSP, aur X-Frame-Options headers add karein.",
            })

        tls = findings.get("tls_certificate", {})
        days_left = tls.get("days_remaining")
        if isinstance(days_left, int) and days_left < 30:
            roadmap.append({
                "priority": "HIGH",
                "area": "SSL/TLS Certificate Expiry",
                "finding": f"Certificate sirf {days_left} din mein expire ho raha hai.",
                "action": "Auto-renewal (Let's Encrypt / Cloudflare / hosting SSL) turant renew aur verify karein.",
            })
        elif tls.get("error"):
            roadmap.append({
                "priority": "HIGH",
                "area": "SSL/TLS Handshake",
                "finding": f"HTTPS TLS check fail hua: {tls.get('error')}",
                "action": "Check karein ki port 443 par valid SSL certificate active hai ya nahi.",
            })

        wayback = findings.get("wayback_machine", {})
        if wayback.get("snapshots_found", 0) > 0:
            roadmap.append({
                "priority": "LOW",
                "area": "Wayback Machine Archive",
                "finding": f"{wayback.get('snapshots_found')} purane archived URLs mile.",
                "action": "Check karein ki kisi purane snapshot mein personal info ya old keys toh nahi; zaroorat ho toh archive.org se removal request karein.",
            })

        ips = dns_res.get("records", {}).get("A", [])
        if ips:
            roadmap.append({
                "priority": "INFO",
                "area": "Server IP Exposure",
                "finding": f"Public A record IP(s): {', '.join(ips)}",
                "action": "Har public IP par unnecessary ports band rakhein (firewall / Cloudflare proxy use karein).",
            })

    elif ttype == "ip":
        shodan = findings.get("ip_intel", {}).get("shodan_internetdb", {})
        ports = shodan.get("ports", [])
        vulns = shodan.get("vulns", [])
        if ports:
            roadmap.append({
                "priority": "HIGH" if vulns else "MEDIUM",
                "area": "Open Ports & CVEs",
                "finding": f"Ports: {ports} | Known CVEs: {len(vulns)}",
                "action": "Sirf zaroori ports (e.g. 80/443) khule rakhein, baaki firewall se block karein aur server packages update karein.",
            })

    elif ttype == "email":
        em = findings.get("email_audit", {})
        if em.get("gravatar_public_profile"):
            roadmap.append({
                "priority": "MEDIUM",
                "area": "Gravatar Public Profile",
                "finding": "Is email par ek public Gravatar profile/avatar active hai.",
                "action": "Agar privacy chahiye toh Gravatar account se public profile/photo remove karein.",
            })
        hibp = em.get("hibp_breach_check", {})
        if hibp.get("breaches_count", 0) > 0:
            roadmap.append({
                "priority": "HIGH",
                "area": "Data Breach Exposure",
                "finding": f"Email {hibp.get('breaches_count')} breach(es) mein mila: {', '.join(hibp.get('breaches', []))}",
                "action": "Affected websites ke passwords turant badlein aur 2FA enable karein.",
            })
        roadmap.append({
            "priority": "INFO",
            "area": "Registered Accounts & Alias Hygiene",
            "finding": "Old registrations check karne ke liye epieos.com / Holehe aur haveibeenpwned.com verify karein.",
            "action": "Purane unused accounts delete karein aur future signups ke liye email aliases use karein.",
        })

    elif ttype == "phone":
        ph = findings.get("phone_metadata", {})
        roadmap.append({
            "priority": "INFO",
            "area": "Phone Number Public Exposure",
            "finding": f"Valid={ph.get('valid_number')}, Region={ph.get('region')}, Carrier={ph.get('carrier')}, Type={ph.get('line_type')}",
            "action": "Google 'Results about you' mein check karein ki number public web par index toh nahi hai, aur social apps par 'Who can find me by phone' ko Private/Contacts-only rakhein.",
        })

    elif ttype == "username":
        gh = findings.get("github_footprint", {})
        if gh.get("found"):
            roadmap.append({
                "priority": "MEDIUM",
                "area": "GitHub Public Exposure",
                "finding": f"GitHub profile '{gh.get('username')}' aur {gh.get('profile', {}).get('public_repos', 0)} public repos mili.",
                "action": "Check karein ki public repos ya commit history mein personal email, .env, ya API keys toh nahi hain.",
            })
        roadmap.append({
            "priority": "INFO",
            "area": "Cross-Platform Footprint",
            "finding": "Username check ke liye WhatsMyName / Sherlock use karein.",
            "action": "Purane unused accounts delete karein aur sensitive platforms par alag-alag usernames rakhein.",
        })

    if not roadmap:
        roadmap.append({
            "priority": "INFO",
            "area": "General OPSEC",
            "finding": "Koi bada public risk automatically flag nahi hua (ya target details manual verify karein).",
            "action": "2FA enable rakhein, Google 'Results about you' check karein, aur email aliases use karein.",
        })

    return roadmap


async def run_full_passive_audit(raw_target: str) -> Dict[str, Any]:
    """Run all relevant passive OSINT checks based on the detected target type."""
    info = detect_target_type(raw_target)
    ttype = info["type"]
    host = info["host"]
    findings: Dict[str, Any] = {}

    if ttype in ("domain", "url"):
        tasks = {
            "dns": check_dns(host),
            "rdap_whois": check_rdap_whois(host),
            "crtsh_subdomains": check_crtsh_subdomains(host),
            "wayback_machine": check_wayback_snapshots(host),
            "security_headers": check_security_headers(info["target"]),
            "tls_certificate": check_tls_certificate(host),
        }
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)
        for key, res in zip(tasks.keys(), results):
            findings[key] = {"error": str(res)} if isinstance(res, Exception) else res

        a_records = findings.get("dns", {}).get("records", {}).get("A", [])
        if a_records:
            findings["primary_ip_intel"] = await check_ip_internetdb(a_records[0])

    elif ttype == "ip":
        findings["ip_intel"] = await check_ip_internetdb(info["target"])

    elif ttype == "email":
        findings["email_audit"] = await check_email_passive(info["target"])

    elif ttype == "phone":
        findings["phone_metadata"] = check_phone_passive(info["target"])

    elif ttype == "username":
        findings["github_footprint"] = await check_github_footprint(info["target"])

    roadmap = build_remediation_roadmap(info, findings)
    return {
        "detected_input": info,
        "findings": findings,
        "remediation_roadmap": roadmap,
    }
