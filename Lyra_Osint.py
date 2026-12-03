#!/usr/bin/env python3
# ==========================================================
# LYRA PRO v3 - OSINT PASIVO DE FUENTES PÚBLICAS
# By: @Condor2026
# ----------------------------------------------------------
# Solo consulta información pública (DNS, RDAP, logs de
# transparencia de certificados, perfiles públicos, etc.).
# No envía mensajes, no sondea servidores de correo, no hace
# login ni usa APIs privadas. Úsalo solo de forma legal y ética.
#
# Dependencias:  pip install requests dnspython phonenumbers
# Uso:
#   python lyra_pro.py                      -> menú interactivo
#   python lyra_pro.py email  a@b.com [--pivot]
#   python lyra_pro.py phone  +34612345678  [--region ES]
#   python lyra_pro.py domain ejemplo.com   [--fast]
#   python lyra_pro.py ip     8.8.8.8
#   python lyra_pro.py user   alguien [--engine lyra|maigret|sherlock|all]
#   python lyra_pro.py auto   <objetivo>
#   python lyra_pro.py dorks  <objetivo>
#   python lyra_pro.py install [maigret|sherlock|all]
#   python lyra_pro.py cache clear
# Opciones comunes: --json  -o ARCHIVO  -f LISTA.txt  --no-color  --no-log
# ==========================================================
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import ipaddress
import json
import os
import random
import re
import shutil
import sqlite3
import string
import subprocess
import sys
import tempfile
import threading
import time
import venv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

try:
    import requests
except ImportError:  # pragma: no cover
    sys.exit("Falta 'requests'. Instala: pip install requests dnspython phonenumbers")

try:
    import dns.exception
    import dns.resolver
    import dns.reversename
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder
    from phonenumbers import timezone as pn_timezone
    HAS_PHONE = True
except ImportError:
    HAS_PHONE = False

__version__ = "3.0"

# ==========================================================
# CONFIGURACIÓN Y RUTAS (en ~/.lyra, no en el directorio actual)
# ==========================================================
HOME = Path(os.environ.get("LYRA_HOME", Path.home() / ".lyra"))
HOME.mkdir(parents=True, exist_ok=True)
try:
    os.chmod(HOME, 0o700)
except OSError:
    pass
CACHE_DB = HOME / "cache.db"
AUDIT_LOG = HOME / "audit.log"
TOOLS_VENV = HOME / "tools_venv"

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) "
              "Gecko/20100101 Firefox/128.0")
HEADERS = {"User-Agent": USER_AGENT, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
           "Accept-Language": "en-US,en;q=0.8"}

USERNAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,38}$")
EMAIL_RE = re.compile(r"^[a-z0-9._%+'\-]{1,64}@(?:[a-z0-9-]{1,63}\.)+[a-z][a-z0-9-]{1,62}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
PHONE_RE = re.compile(r"^\+[\d\s().-]{6,24}$")

# ==========================================================
# COLORES (se desactivan si no es una terminal o con NO_COLOR)
# ==========================================================
_CODES = dict(RED='\033[91m', GREEN='\033[92m', YELLOW='\033[93m', ORANGE='\033[38;5;208m',
              WHITE='\033[97m', CYAN='\033[96m', PURPLE='\033[95m', GRAY='\033[90m',
              BOLD='\033[1m', RESET='\033[0m')
ANSI_RE = re.compile(r"\033\[[0-9;]*m")


class C:  # noqa: D101
    pass


def set_color(on: bool) -> None:
    for k, v in _CODES.items():
        setattr(C, k, v if on else '')


set_color(sys.stdout.isatty() and not os.environ.get("NO_COLOR"))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
except Exception:
    pass


def hdr(t: str) -> str:
    return (f"\n{C.CYAN}╔{'═' * 58}╗\n║{t.center(58)}║\n╚{'═' * 58}╝{C.RESET}")


def kv(k: str, v: Any) -> str:
    return f"{C.CYAN}{k}: {C.WHITE}{v}{C.RESET}"


def sec(t: str) -> str:
    return f"\n{C.CYAN}{C.BOLD}▌ {t}{C.RESET}"


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


# ==========================================================
# CACHE (SQLite, con lock; no cachea errores)
# ==========================================================
class Cache:
    def __init__(self, path: Path):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("CREATE TABLE IF NOT EXISTS cache "
                         "(key TEXT PRIMARY KEY, value TEXT, ts INTEGER, ttl INTEGER)")
        self._db.commit()

    def get(self, key: str) -> Optional[Any]:
        with self._lock:
            try:
                row = self._db.execute("SELECT value, ts, ttl FROM cache WHERE key=?", (key,)).fetchone()
            except sqlite3.Error:
                return None
        if row and time.time() - row[1] < row[2]:
            try:
                return json.loads(row[0])
            except ValueError:
                return None
        return None

    def set(self, key: str, value: Any, ttl: int = 3600) -> None:
        with self._lock:
            try:
                self._db.execute("REPLACE INTO cache VALUES (?,?,?,?)",
                                 (key, json.dumps(value, default=str), int(time.time()), ttl))
                self._db.commit()
            except (sqlite3.Error, TypeError, ValueError):
                pass

    def clear(self) -> None:
        with self._lock:
            self._db.execute("DELETE FROM cache")
            self._db.commit()


cache = Cache(CACHE_DB)


def audit(kind: str, target: str) -> None:
    """Registro local de consultas realizadas (trazabilidad de uso ético)."""
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(f"{now()}\t{kind}\t{target}\n")
    except OSError:
        pass


# ==========================================================
# HTTP / DNS HELPERS
# ==========================================================
@dataclass
class Resp:
    status: int
    url: str
    text: str
    error: str = ""      # '', 'dns', 'timeout', 'other'


def http_get(url: str, timeout: Tuple[int, int] = (5, 12), max_bytes: int = 250_000) -> Resp:
    """GET con límite de tamaño y de redirecciones. Nunca lanza excepciones."""
    s = requests.Session()
    s.max_redirects = 5
    s.headers.update(HEADERS)
    try:
        with s.get(url, timeout=timeout, allow_redirects=True, stream=True) as r:
            buf = b""
            for chunk in r.iter_content(8192):
                buf += chunk
                if len(buf) >= max_bytes:
                    break
            try:
                text = buf.decode(r.encoding or "utf-8", errors="replace")
            except LookupError:
                text = buf.decode("utf-8", errors="replace")
            return Resp(r.status_code, r.url, text)
    except requests.exceptions.Timeout:
        return Resp(0, url, "", "timeout")
    except requests.exceptions.ConnectionError as e:
        msg = str(e).lower()
        dns_fail = any(x in msg for x in ("name or service not known", "getaddrinfo", "nameresolution",
                                          "nodename nor servname", "no address associated"))
        return Resp(0, url, "", "dns" if dns_fail else "other")
    except requests.RequestException:
        return Resp(0, url, "", "other")
    finally:
        s.close()


def _resolver():
    r = dns.resolver.Resolver()
    r.timeout, r.lifetime = 3, 6
    return r


def dns_query(name: str, rtype: str) -> List[Any]:
    if not HAS_DNS:
        return []
    try:
        return list(_resolver().resolve(name, rtype))
    except dns.exception.DNSException:
        return []
    except Exception:
        return []


def dns_txt(name: str) -> List[str]:
    out = []
    for r in dns_query(name, "TXT"):
        try:
            out.append("".join(s.decode("utf-8", "replace") for s in r.strings))
        except Exception:
            out.append(str(r).strip('"'))
    return out


def dns_mx(name: str) -> List[Dict[str, Any]]:
    recs = [{"exchange": str(r.exchange).rstrip("."), "preference": int(r.preference)}
            for r in dns_query(name, "MX")]
    return sorted(recs, key=lambda x: x["preference"])


def dns_simple(name: str, rtype: str) -> List[str]:
    return sorted({str(r).rstrip(".") for r in dns_query(name, rtype)})


# ==========================================================
# VALIDACIÓN Y DETECCIÓN DE TIPO
# ==========================================================
def normalize_domain(raw: str) -> str:
    raw = raw.strip().lower()
    if "://" in raw:
        raw = urlparse(raw).hostname or raw
    raw = raw.split("/")[0].split(":")[0].rstrip(".")
    try:
        raw = raw.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return raw


def validate_username(u: str) -> Optional[str]:
    if not USERNAME_RE.match(u or ""):
        return ("Username inválido. Usa solo letras, números, '.', '_' o '-' "
                "(máx. 39 caracteres, sin empezar por '-' o '.').")
    return None


def detect_type(target: str) -> str:
    t = target.strip()
    if t.startswith("@"):
        return "username"
    if EMAIL_RE.match(t.lower()):
        return "email"
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    if PHONE_RE.match(t):
        return "phone"
    if DOMAIN_RE.match(normalize_domain(t)):
        return "domain"
    return "username"


# ==========================================================
# EMAIL
# ==========================================================
DISPOSABLE = {
    "mailinator.com", "guerrillamail.com", "guerrillamail.net", "guerrillamail.org", "sharklasers.com",
    "grr.la", "tempmail.com", "temp-mail.org", "10minutemail.com", "throwawaymail.com", "yopmail.com",
    "yopmail.fr", "getnada.com", "fakeinbox.com", "maildrop.cc", "trashmail.com", "dispostable.com",
    "mailnesia.com", "mintemail.com", "moakt.com", "tempail.com", "emailondeck.com", "spamgourmet.com",
    "burnermail.io", "discard.email", "mohmal.com", "tmpmail.org", "tempinbox.com", "ghostmail.com",
}
ROLE_ACCOUNTS = {"admin", "administrator", "info", "contact", "contacto", "support", "soporte", "sales",
                 "ventas", "hello", "office", "billing", "abuse", "postmaster", "webmaster", "noreply",
                 "no-reply", "security", "hr", "jobs", "press", "marketing"}
MX_PROVIDERS = [
    ("google.com", "Google Workspace / Gmail"), ("googlemail.com", "Google Workspace / Gmail"),
    ("protection.outlook.com", "Microsoft 365"), ("outlook.com", "Microsoft Outlook/365"),
    ("zoho.", "Zoho Mail"), ("protonmail", "Proton Mail"), ("proton.ch", "Proton Mail"),
    ("icloud.com", "Apple iCloud Mail"), ("yahoodns.net", "Yahoo Mail"), ("mimecast", "Mimecast"),
    ("pphosted.com", "Proofpoint"), ("secureserver.net", "GoDaddy"), ("ovh.net", "OVH"),
    ("ionos", "IONOS"), ("mailgun", "Mailgun"), ("registrar-servers.com", "Namecheap"),
]
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2",
                  "mail", "dkim", "smtp", "mandrill", "zoho", "protonmail"]


def email_auth(domain: str) -> Dict[str, Any]:
    """SPF / DKIM (selectores comunes) / DMARC mediante DNS público."""
    out: Dict[str, Any] = {"spf": None, "spf_policy": None, "dmarc": None, "dmarc_policy": None,
                           "dkim_selectors": []}
    spf = next((t for t in dns_txt(domain) if t.lower().startswith("v=spf1")), None)
    if spf:
        out["spf"] = spf
        m = re.search(r"(?:^|\s)([+\-~?]?)all(?:\s|$)", spf)
        out["spf_policy"] = {"-": "estricto (-all)", "~": "softfail (~all)", "?": "neutral (?all)",
                             "+": "PERMISIVO (+all)", "": "PERMISIVO (+all)"}.get(m.group(1)) if m else "sin 'all'"
    dmarc = next((t for t in dns_txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")), None)
    if dmarc:
        out["dmarc"] = dmarc
        m = re.search(r"\bp=(\w+)", dmarc, re.I)
        out["dmarc_policy"] = m.group(1).lower() if m else None

    def probe(sel: str) -> Optional[str]:
        return sel if dns_query(f"{sel}._domainkey.{domain}", "TXT") or \
            dns_query(f"{sel}._domainkey.{domain}", "CNAME") else None

    with cf.ThreadPoolExecutor(max_workers=7) as ex:
        out["dkim_selectors"] = sorted(s for s in ex.map(probe, DKIM_SELECTORS) if s)
    return out


def gravatar_lookup(email: str) -> Dict[str, Any]:
    try:
        h = hashlib.md5(email.encode(), usedforsecurity=False).hexdigest()  # type: ignore[call-arg]
    except TypeError:
        h = hashlib.md5(email.encode()).hexdigest()
    r = http_get(f"https://en.gravatar.com/{h}.json", timeout=(5, 10))
    info: Dict[str, Any] = {"found": False}
    if r.status == 200:
        try:
            e = json.loads(r.text)["entry"][0]
            info = {"found": True, "display_name": e.get("displayName"),
                    "preferred_username": e.get("preferredUsername"),
                    "location": e.get("currentLocation"),
                    "accounts": [{"name": a.get("shortname"), "url": a.get("url")}
                                 for a in e.get("accounts", [])],
                    "urls": [u.get("value") for u in e.get("urls", [])]}
        except (ValueError, KeyError, IndexError):
            pass
    elif r.status == 0:
        info["error"] = "no se pudo consultar"
    return info


class EmailAnalyzer:
    def analyze(self, email: str, **_: Any) -> Dict[str, Any]:
        email = email.strip().lower()
        if not EMAIL_RE.match(email):
            return {"type": "email", "target": email, "error": "Email inválido"}
        if not HAS_DNS:
            return {"type": "email", "target": email, "error": "Falta dnspython (pip install dnspython)"}
        local, domain = email.rsplit("@", 1)
        key = f"email_v3_{email}"
        cached = cache.get(key)
        if cached:
            return cached
        with cf.ThreadPoolExecutor(max_workers=3) as ex:
            f_mx = ex.submit(dns_mx, domain)
            f_auth = ex.submit(email_auth, domain)
            f_grav = ex.submit(gravatar_lookup, email)
            mx, auth, grav = f_mx.result(), f_auth.result(), f_grav.result()
        provider = next((name for needle, name in MX_PROVIDERS
                         if any(needle in m["exchange"].lower() for m in mx)), None)
        base = re.sub(r"\+.*$", "", local)  # quita alias +tag
        cands = {base, base.replace(".", ""), base.replace(".", "_")}
        cands = sorted(c for c in cands if USERNAME_RE.match(c))
        res = {"type": "email", "target": email, "timestamp": now(), "data": {
            "local": local, "domain": domain, "role_account": base in ROLE_ACCOUNTS,
            "username_candidates": cands,
            "mx": mx, "provider": provider,
            "disposable": domain in DISPOSABLE,
            "auth": auth, "gravatar": grav}}
        cache.set(key, res, 3600)
        return res


# ==========================================================
# TELÉFONO
# ==========================================================
class PhoneAnalyzer:
    def analyze(self, number: str, region: Optional[str] = None, **_: Any) -> Dict[str, Any]:
        if not HAS_PHONE:
            return {"type": "phone", "target": number, "error": "Falta phonenumbers (pip install phonenumbers)"}
        try:
            p = phonenumbers.parse(number.strip(), region.upper() if region else None)
        except phonenumbers.NumberParseException as e:
            return {"type": "phone", "target": number,
                    "error": f"No se pudo interpretar el número ({e}). Usa formato +CÓDIGO... o --region ES"}
        tipos = {v: k for k, v in vars(phonenumbers.PhoneNumberType).items() if k.isupper()}
        valid = phonenumbers.is_valid_number(p)
        return {"type": "phone", "target": number, "timestamp": now(), "data": {
            "valid": valid,
            "possible": phonenumbers.is_possible_number(p),
            "e164": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164),
            "international": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "national": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.NATIONAL),
            "region": phonenumbers.region_code_for_number(p),
            "country_code": p.country_code,
            "carrier": carrier.name_for_number(p, "es") or None,
            "location": geocoder.description_for_number(p, "es") or None,
            "timezones": list(pn_timezone.time_zones_for_number(p)),
            "line_type": tipos.get(phonenumbers.number_type(p), "UNKNOWN"),
        }}


# ==========================================================
# DOMINIO / IP
# ==========================================================
def rdap_domain(domain: str) -> Dict[str, Any]:
    key = f"rdap_{domain}"
    c = cache.get(key)
    if c:
        return c
    r = http_get(f"https://rdap.org/domain/{quote(domain)}", timeout=(6, 20))
    out: Dict[str, Any] = {"available": False}
    if r.status == 404:
        out["note"] = "RDAP 404: dominio no registrado o TLD sin RDAP"
        return out
    if r.status != 200:
        out["note"] = "RDAP no disponible"
        return out
    try:
        j = json.loads(r.text)
    except ValueError:
        out["note"] = "Respuesta RDAP no válida"
        return out
    out["available"] = True
    out["status"] = j.get("status", [])
    out["events"] = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
    out["nameservers"] = sorted(n.get("ldhName", "").lower() for n in j.get("nameservers", []))
    for ent in j.get("entities", []):
        if "registrar" in ent.get("roles", []):
            try:
                for item in ent["vcardArray"][1]:
                    if item[0] == "fn":
                        out["registrar"] = item[3]
            except (KeyError, IndexError, TypeError):
                pass
    cache.set(key, out, 86400)
    return out


def ct_subdomains(domain: str) -> Dict[str, Any]:
    """Subdominios desde logs públicos de Certificate Transparency (crt.sh)."""
    key = f"ct_{domain}"
    c = cache.get(key)
    if c:
        return c
    r = http_get(f"https://crt.sh/?q=%25.{quote(domain)}&output=json", timeout=(6, 40), max_bytes=8_000_000)
    if r.status != 200:
        return {"ok": False, "subdomains": [], "note": "crt.sh no respondió (inténtalo más tarde)"}
    try:
        rows = json.loads(r.text)
    except ValueError:
        return {"ok": False, "subdomains": [], "note": "respuesta truncada o inválida de crt.sh"}
    subs = set()
    for row in rows:
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n == domain or n.endswith("." + domain):
                subs.add(n)
    out = {"ok": True, "subdomains": sorted(subs)}
    cache.set(key, out, 6 * 3600)
    return out


def wayback(domain: str) -> Dict[str, Any]:
    r = http_get(f"https://archive.org/wayback/available?url={quote(domain)}", timeout=(5, 12))
    try:
        snap = json.loads(r.text).get("archived_snapshots", {}).get("closest")
        return {"ok": True, "closest": snap}
    except ValueError:
        return {"ok": False, "closest": None}


class DomainAnalyzer:
    def analyze(self, domain: str, fast: bool = False, **_: Any) -> Dict[str, Any]:
        domain = normalize_domain(domain)
        if not DOMAIN_RE.match(domain):
            return {"type": "domain", "target": domain, "error": "Dominio inválido"}
        if not HAS_DNS:
            return {"type": "domain", "target": domain, "error": "Falta dnspython (pip install dnspython)"}
        with cf.ThreadPoolExecutor(max_workers=4) as ex:
            f_rdap = ex.submit(rdap_domain, domain)
            f_ct = None if fast else ex.submit(ct_subdomains, domain)
            f_wb = None if fast else ex.submit(wayback, domain)
            records = {t: dns_simple(domain, t) for t in ("A", "AAAA", "NS", "CNAME", "CAA")}
            records["MX"] = [f"{m['exchange']} (prio {m['preference']})" for m in dns_mx(domain)]
            records["TXT"] = dns_txt(domain)
            auth = email_auth(domain)
            res = {"type": "domain", "target": domain, "timestamp": now(), "data": {
                "dns": records, "email_auth": auth, "rdap": f_rdap.result(),
                "subdomains": f_ct.result() if f_ct else None,
                "wayback": f_wb.result() if f_wb else None}}
        return res


class IPAnalyzer:
    def analyze(self, ip: str, **_: Any) -> Dict[str, Any]:
        try:
            addr = ipaddress.ip_address(ip.strip())
        except ValueError:
            return {"type": "ip", "target": ip, "error": "IP inválida"}
        if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
            return {"type": "ip", "target": ip, "error": "IP privada/reservada: no hay datos públicos"}
        ptr: List[str] = []
        if HAS_DNS:
            try:
                ptr = [str(x).rstrip(".") for x in
                       _resolver().resolve(dns.reversename.from_address(str(addr)), "PTR")]
            except Exception:
                pass
        r = http_get(f"https://rdap.org/ip/{quote(str(addr))}", timeout=(6, 20))
        info: Dict[str, Any] = {}
        if r.status == 200:
            try:
                j = json.loads(r.text)
                info = {"name": j.get("name"), "handle": j.get("handle"), "country": j.get("country"),
                        "range": f"{j.get('startAddress')} - {j.get('endAddress')}", "type": j.get("type")}
            except ValueError:
                pass
        return {"type": "ip", "target": str(addr), "timestamp": now(),
                "data": {"version": addr.version, "reverse_dns": ptr, "rdap": info}}


# ==========================================================
# SITIOS PARA USERNAME (solo URLs basadas en nombre de usuario)
# (nombre, categoría, plantilla)
# ==========================================================
SITES: List[Tuple[str, str, str]] = [
    # social
    ("Twitter/X", "social", "https://x.com/{username}"),
    ("Instagram", "social", "https://www.instagram.com/{username}/"),
    ("Facebook", "social", "https://www.facebook.com/{username}"),
    ("TikTok", "social", "https://www.tiktok.com/@{username}"),
    ("Threads", "social", "https://www.threads.net/@{username}"),
    ("Pinterest", "social", "https://www.pinterest.com/{username}/"),
    ("Reddit", "social", "https://www.reddit.com/user/{username}"),
    ("Tumblr", "social", "https://{username}.tumblr.com"),
    ("VK", "social", "https://vk.com/{username}"),
    ("Mastodon.social", "social", "https://mastodon.social/@{username}"),
    ("Bluesky", "social", "https://bsky.app/profile/{username}.bsky.social"),
    ("Minds", "social", "https://www.minds.com/{username}"),
    ("Telegram", "social", "https://t.me/{username}"),
    ("Snapchat", "social", "https://www.snapchat.com/add/{username}"),
    ("Meneame", "social", "https://www.meneame.net/user/{username}"),
    ("Linktree", "social", "https://linktr.ee/{username}"),
    ("About.me", "social", "https://about.me/{username}"),
    ("Gravatar", "social", "https://gravatar.com/{username}"),
    ("Quora", "social", "https://www.quora.com/profile/{username}"),
    ("Disqus", "social", "https://disqus.com/by/{username}/"),
    ("Wattpad", "social", "https://www.wattpad.com/user/{username}"),
    # dev
    ("GitHub", "dev", "https://github.com/{username}"),
    ("GitLab", "dev", "https://gitlab.com/{username}"),
    ("Bitbucket", "dev", "https://bitbucket.org/{username}/"),
    ("SourceForge", "dev", "https://sourceforge.net/u/{username}/"),
    ("CodePen", "dev", "https://codepen.io/{username}"),
    ("Replit", "dev", "https://replit.com/@{username}"),
    ("Dev.to", "dev", "https://dev.to/{username}"),
    ("Hashnode", "dev", "https://hashnode.com/@{username}"),
    ("Medium", "dev", "https://medium.com/@{username}"),
    ("Keybase", "dev", "https://keybase.io/{username}"),
    ("Pastebin", "dev", "https://pastebin.com/u/{username}"),
    ("HackerNews", "dev", "https://news.ycombinator.com/user?id={username}"),
    ("LeetCode", "dev", "https://leetcode.com/u/{username}/"),
    ("HackerRank", "dev", "https://www.hackerrank.com/profile/{username}"),
    ("Codewars", "dev", "https://www.codewars.com/users/{username}"),
    ("Kaggle", "dev", "https://www.kaggle.com/{username}"),
    ("TryHackMe", "dev", "https://tryhackme.com/p/{username}"),
    ("Scratch", "dev", "https://scratch.mit.edu/users/{username}/"),
    ("WordPress", "dev", "https://{username}.wordpress.com"),
    ("Blogger", "dev", "https://{username}.blogspot.com"),
    ("Substack", "dev", "https://{username}.substack.com"),
    # creativos
    ("Flickr", "creative", "https://www.flickr.com/people/{username}/"),
    ("500px", "creative", "https://500px.com/p/{username}"),
    ("Imgur", "creative", "https://imgur.com/user/{username}"),
    ("Dribbble", "creative", "https://dribbble.com/{username}"),
    ("Behance", "creative", "https://www.behance.net/{username}"),
    ("ArtStation", "creative", "https://www.artstation.com/{username}"),
    ("DeviantArt", "creative", "https://www.deviantart.com/{username}"),
    ("Patreon", "creative", "https://www.patreon.com/{username}"),
    ("Ko-fi", "creative", "https://ko-fi.com/{username}"),
    ("BuyMeACoffee", "creative", "https://www.buymeacoffee.com/{username}"),
    ("itch.io", "creative", "https://{username}.itch.io"),
    # multimedia / gaming
    ("YouTube", "media", "https://www.youtube.com/@{username}"),
    ("Twitch", "media", "https://www.twitch.tv/{username}"),
    ("Kick", "media", "https://kick.com/{username}"),
    ("Vimeo", "media", "https://vimeo.com/{username}"),
    ("Dailymotion", "media", "https://www.dailymotion.com/{username}"),
    ("Rumble", "media", "https://rumble.com/user/{username}"),
    ("SoundCloud", "media", "https://soundcloud.com/{username}"),
    ("Bandcamp", "media", "https://{username}.bandcamp.com"),
    ("Mixcloud", "media", "https://www.mixcloud.com/{username}/"),
    ("Last.fm", "media", "https://www.last.fm/user/{username}"),
    ("Letterboxd", "media", "https://letterboxd.com/{username}/"),
    ("Steam", "gaming", "https://steamcommunity.com/id/{username}"),
    ("PSNProfiles", "gaming", "https://psnprofiles.com/{username}"),
    ("Chess.com", "gaming", "https://www.chess.com/member/{username}"),
    ("Lichess", "gaming", "https://lichess.org/@/{username}"),
    # profesional / educación
    ("Fiverr", "pro", "https://www.fiverr.com/{username}"),
    ("Freelancer", "pro", "https://www.freelancer.com/u/{username}"),
    ("Etsy", "pro", "https://www.etsy.com/shop/{username}"),
    ("eBay", "pro", "https://www.ebay.com/usr/{username}"),
    ("Udemy", "pro", "https://www.udemy.com/user/{username}/"),
    ("Duolingo", "pro", "https://www.duolingo.com/profile/{username}"),
    ("KhanAcademy", "pro", "https://www.khanacademy.org/profile/{username}"),
    ("Wikipedia (User)", "pro", "https://en.wikipedia.org/wiki/User:{username}"),
]
CATEGORIES = sorted({s[1] for s in SITES})


# ==========================================================
# HERRAMIENTAS EXTERNAS (Maigret / Sherlock) EN SU PROPIO VENV
# ==========================================================
def venv_bin(name: str) -> Path:
    if sys.platform == "win32":
        return TOOLS_VENV / "Scripts" / (name + ".exe")
    return TOOLS_VENV / "bin" / name


def find_tool(name: str) -> Optional[List[str]]:
    for cand in (venv_bin(name), Path.home() / ".local" / "bin" / name):
        if cand.exists():
            return [str(cand)]
    w = shutil.which(name)
    return [w] if w else None


PACKAGES = {"maigret": "maigret", "sherlock": "sherlock-project"}


def install_tools(which: List[str]) -> Dict[str, bool]:
    """Instala desde PyPI en un venv aislado (~/.lyra/tools_venv). Sin git clone ni exec arbitrario."""
    results: Dict[str, bool] = {}
    if not TOOLS_VENV.exists():
        print(f"{C.CYAN}Creando entorno virtual aislado en {TOOLS_VENV}...{C.RESET}")
        venv.create(TOOLS_VENV, with_pip=True)
    py = str(venv_bin("python"))
    for name in which:
        print(f"{C.YELLOW}Instalando {name} ({PACKAGES[name]}) desde PyPI...{C.RESET}")
        try:
            subprocess.run([py, "-m", "pip", "install", "--upgrade", PACKAGES[name]], check=True)
            ok = find_tool(name) is not None
        except (subprocess.CalledProcessError, OSError) as e:
            print(f"{C.RED}Error instalando {name}: {e}{C.RESET}")
            ok = False
        results[name] = ok
        print(f"{C.GREEN if ok else C.RED}{'✅' if ok else '❌'} {name}{C.RESET}")
    return results


# ==========================================================
# USERNAME TRACKER
# ==========================================================
LINE_RE = re.compile(r"\[\+\]\s+([^:\n]+?):\s*(https?://\S+)")


def _tokens(text: str, username: str) -> set:
    return set(re.findall(r"[a-z0-9]{3,}", text.lower().replace(username.lower(), " ")[:60_000]))


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / max(1, len(a | b))


class UsernameTracker:
    def __init__(self) -> None:
        self.maigret = find_tool("maigret")
        self.sherlock = find_tool("sherlock")

    def refresh_tools(self) -> None:
        self.maigret, self.sherlock = find_tool("maigret"), find_tool("sherlock")

    # ---------- motor propio con calibración (reduce falsos positivos) ----------
    def _check(self, site: Tuple[str, str, str], username: str) -> Tuple[str, str, str, str]:
        name, cat, tpl = site
        url = tpl.format(username=quote(username, safe=""))
        t = http_get(url, timeout=(5, 10))
        if t.status == 0:
            return name, cat, url, ("not_found" if t.error == "dns" else "inconclusive")
        if t.status in (404, 410):
            return name, cat, url, "not_found"
        if t.status in (401, 403, 429) or t.status >= 500:
            return name, cat, url, "inconclusive"
        if t.status != 200:
            return name, cat, url, "not_found"
        # Calibración: ¿qué devuelve el sitio para un usuario que NO existe?
        fake = "lyra" + "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
        b = http_get(tpl.format(username=fake), timeout=(5, 10))
        if b.status == 0:
            return name, cat, url, ("found" if b.error == "dns" else "inconclusive")
        if b.status in (401, 403, 429) or b.status >= 500:
            return name, cat, url, "inconclusive"
        if b.status != 200:
            return name, cat, url, "found" if username.lower() in t.text.lower() else "possible"
        norm_t = t.url.lower().replace(username.lower(), "{u}")
        norm_b = b.url.lower().replace(fake, "{u}")
        sim = _jaccard(_tokens(t.text, username), _tokens(b.text, fake))
        if norm_t == norm_b and sim >= 0.90:
            return name, cat, url, "inconclusive"   # el sitio responde igual a cualquier usuario
        if norm_t != norm_b and username.lower() not in t.url.lower():
            return name, cat, url, "possible"
        return name, cat, url, ("found" if username.lower() in t.text.lower() else "possible")

    def track_lyra(self, username: str, category: Optional[str] = None, threads: int = 20, **_: Any) -> Dict[str, Any]:
        err = validate_username(username)
        if err:
            return {"type": "username", "target": username, "engine": "LYRA", "error": err}
        sites = [s for s in SITES if not category or s[1] == category]
        key = f"lyra_user_v3_{username.lower()}_{category or 'all'}"
        cached = cache.get(key)
        if cached:
            return cached
        res: Dict[str, Any] = {"type": "username", "target": username, "engine": f"LYRA ({len(sites)} sitios)",
                               "timestamp": now(), "checked": len(sites), "found": [], "possible": [],
                               "inconclusive": [], "not_found": 0}
        done = 0
        with cf.ThreadPoolExecutor(max_workers=max(1, min(threads, 40))) as ex:
            futs = [ex.submit(self._check, s, username) for s in sites]
            for f in cf.as_completed(futs):
                done += 1
                if sys.stderr.isatty():
                    print(f"\r{C.GRAY}  progreso: {done}/{len(sites)}{C.RESET}", end="", file=sys.stderr)
                try:
                    name, cat, url, state = f.result()
                except Exception:
                    res["inconclusive"].append({"name": "?", "url": ""})
                    continue
                if state == "found":
                    res["found"].append({"name": name, "category": cat, "url": url})
                elif state == "possible":
                    res["possible"].append({"name": name, "category": cat, "url": url})
                elif state == "inconclusive":
                    res["inconclusive"].append({"name": name, "url": url})
                else:
                    res["not_found"] += 1
        if sys.stderr.isatty():
            print(file=sys.stderr)
        for k in ("found", "possible", "inconclusive"):
            res[k].sort(key=lambda x: x["name"])
        cache.set(key, res, 3600)
        return res

    # ---------- Maigret ----------
    def track_maigret(self, username: str, top_sites: int = 500, tool_timeout: int = 900, **_: Any) -> Dict[str, Any]:
        base = {"type": "username", "target": username, "engine": "Maigret", "found": [], "raw_output": ""}
        err = validate_username(username)
        if err:
            return {**base, "error": err}
        if not self.maigret:
            return {**base, "error": "Maigret no está instalado (usa: install maigret)."}
        tmp = tempfile.mkdtemp(prefix="lyra_maigret_")
        try:
            attempts = [
                self.maigret + [username, "--no-progressbar", "--no-color", "--timeout", "10",
                                "--top-sites", str(top_sites), "--no-recursion", "--no-extracting",
                                "-J", "simple", "--folderoutput", tmp],
                self.maigret + [username, "-J", "simple", "--folderoutput", tmp],  # por si cambian flags
            ]
            proc = None
            for cmd in attempts:
                print(f"{C.GRAY}Ejecutando: {' '.join(cmd)}{C.RESET}", file=sys.stderr)
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=tool_timeout)
                except subprocess.TimeoutExpired:
                    return {**base, "error": f"Timeout ({tool_timeout}s). Prueba --top-sites menor."}
                if proc.returncode == 0 or "unrecognized arguments" not in (proc.stderr or ""):
                    break
            seen = {}
            for jf in Path(tmp).rglob("*.json"):
                try:
                    data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
                except (OSError, ValueError):
                    continue
                if isinstance(data, dict):
                    for site, info in data.items():
                        if not isinstance(info, dict):
                            continue
                        url = info.get("url_user") or info.get("url")
                        st = info.get("status")
                        st = (st.get("status") if isinstance(st, dict) else st)
                        claimed = st is None or str(st).lower() in ("claimed", "found", "true")
                        if url and claimed:
                            seen[site] = url
            if proc is not None:
                for m in LINE_RE.finditer(proc.stdout or ""):
                    seen.setdefault(m.group(1).strip(), m.group(2).strip())
                if not seen:
                    base["raw_output"] = ((proc.stderr or "") + (proc.stdout or ""))[:1500]
            base["found"] = [{"name": k, "url": v} for k, v in sorted(seen.items())]
            base["timestamp"] = now()
            return base
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    # ---------- Sherlock ----------
    def track_sherlock(self, username: str, tool_timeout: int = 900, **_: Any) -> Dict[str, Any]:
        base = {"type": "username", "target": username, "engine": "Sherlock", "found": [], "raw_output": ""}
        err = validate_username(username)
        if err:
            return {**base, "error": err}
        if not self.sherlock:
            return {**base, "error": "Sherlock no está instalado (usa: install sherlock)."}
        cmd = self.sherlock + [username, "--print-found", "--no-color", "--timeout", "10"]
        print(f"{C.GRAY}Ejecutando: {' '.join(cmd)}{C.RESET}", file=sys.stderr)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=tool_timeout)
        except subprocess.TimeoutExpired:
            return {**base, "error": f"Timeout ({tool_timeout}s)"}
        except OSError as e:
            return {**base, "error": f"No se pudo ejecutar Sherlock: {e}"}
        seen = {m.group(1).strip(): m.group(2).strip() for m in LINE_RE.finditer(proc.stdout or "")}
        base["found"] = [{"name": k, "url": v} for k, v in sorted(seen.items())]
        if not seen:
            base["raw_output"] = ((proc.stderr or "") + (proc.stdout or ""))[:1500]
        base["timestamp"] = now()
        return base


# ==========================================================
# DORKS (solo se generan; nunca se ejecutan automáticamente)
# ==========================================================
def make_dorks(target: str) -> Dict[str, Any]:
    kind = detect_type(target)
    t = target.strip().lstrip("@") if kind == "username" else target.strip()
    d: List[str] = []
    if kind == "email":
        local = t.split("@")[0]
        d = [f'"{t}"', f'"{local}" site:github.com', f'"{t}" site:pastebin.com', f'"{t}" filetype:pdf']
    elif kind == "phone":
        try:
            p = phonenumbers.parse(t, None)
            d = [f'"{phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164)}"',
                 f'"{phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL)}"',
                 f'"{phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.NATIONAL)}"']
        except Exception:
            d = [f'"{t}"']
    elif kind == "domain":
        dom = normalize_domain(t)
        d = [f"site:{dom}", f"site:{dom} filetype:pdf", f'"@{dom}"', f'"{dom}" -site:{dom}']
    elif kind == "ip":
        d = [f'"{t}"']
    else:
        d = [f'"{t}"', f'"{t}" site:github.com', f'"{t}" site:reddit.com', f'inurl:"{t}"']
    return {"type": "dorks", "target": target, "kind": kind,
            "queries": [{"q": q, "url": "https://www.google.com/search?q=" + quote(q)} for q in d]}


# ==========================================================
# RENDER
# ==========================================================
def _yn(v: Any) -> str:
    return f"{C.GREEN}✅{C.RESET}" if v else f"{C.RED}❌{C.RESET}"


def render(r: Dict[str, Any]) -> str:
    kind = r.get("type")
    if "error" in r:
        return f"\n{C.RED}❌ [{r.get('target', '')}] {r['error']}{C.RESET}"
    fn = {"email": render_email, "phone": render_phone, "domain": render_domain, "ip": render_ip,
          "username": render_user, "dorks": render_dorks}.get(str(kind))
    return fn(r) if fn else json.dumps(r, indent=2, ensure_ascii=False, default=str)


def render_email(r: Dict[str, Any]) -> str:
    d = r["data"]
    o = [hdr("📧 ANÁLISIS DE EMAIL"), kv("Email", r["target"]), kv("Dominio", d["domain"])]
    o.append(sec("Servidores MX"))
    if d["mx"]:
        o += [f"{C.WHITE}  📤 {m['exchange']} (prio {m['preference']})" for m in d["mx"][:5]]
        if d["provider"]:
            o.append(kv("  Proveedor probable", d["provider"]))
    else:
        o.append(f"{C.YELLOW}  ⚠️ Sin registros MX: el dominio no recibe correo{C.RESET}")
    o.append(sec("Calidad del email"))
    o.append(f"{C.WHITE}  Dominio desechable: {'⚠️ SÍ' if d['disposable'] else '✅ NO'}")
    o.append(f"{C.WHITE}  Cuenta de rol (info@, admin@...): {'sí' if d['role_account'] else 'no'}")
    a = d["auth"]
    o.append(sec("Autenticación del dominio (DNS público)"))
    o.append(f"{C.WHITE}  SPF:   {_yn(a['spf'])} {a['spf_policy'] or ''}")
    o.append(f"{C.WHITE}  DKIM:  {_yn(a['dkim_selectors'])} {', '.join(a['dkim_selectors']) or '(selectores comunes no encontrados)'}")
    o.append(f"{C.WHITE}  DMARC: {_yn(a['dmarc'])} {('política: ' + a['dmarc_policy']) if a['dmarc_policy'] else ''}")
    g = d["gravatar"]
    o.append(sec("Gravatar (perfil público asociado al email)"))
    if g.get("found"):
        o.append(f"{C.GREEN}  ✅ Perfil encontrado{C.RESET}")
        for k, lbl in (("display_name", "Nombre"), ("preferred_username", "Usuario"), ("location", "Ubicación")):
            if g.get(k):
                o.append(kv(f"  {lbl}", g[k]))
        for acc in g.get("accounts", []):
            o.append(f"{C.WHITE}  🔗 {acc.get('name')}: {acc.get('url')}")
    else:
        o.append(f"{C.GRAY}  Sin perfil público{C.RESET}")
    if d["username_candidates"]:
        o.append(sec("Posibles usernames derivados"))
        o.append(f"{C.WHITE}  {', '.join(d['username_candidates'])}")
    if r.get("pivot"):
        o.append(render_user(r["pivot"]))
    return "\n".join(o) + C.RESET


def render_phone(r: Dict[str, Any]) -> str:
    d = r["data"]
    o = [hdr("📱 ANÁLISIS DE TELÉFONO"), kv("Entrada", r["target"]), kv("E.164", d["e164"]),
         kv("Internacional", d["international"]), kv("Nacional", d["national"]),
         kv("Válido", "✅ sí" if d["valid"] else ("⚠️ no (pero posible)" if d["possible"] else "❌ no")),
         kv("País/Región", f"{d['region']} (+{d['country_code']})"),
         kv("Tipo de línea", d["line_type"]),
         kv("Operador (original)", d["carrier"] or "N/D"),
         kv("Zona geográfica", d["location"] or "N/D"),
         kv("Zonas horarias", ", ".join(d["timezones"]) or "N/D"),
         f"\n{C.GRAY}ℹ️ El operador es el de la asignación original (la portabilidad puede haberlo cambiado) y la"
         f" zona es la del prefijo: NO indica dónde está el dispositivo.{C.RESET}"]
    return "\n".join(o)


def render_domain(r: Dict[str, Any]) -> str:
    d = r["data"]
    o = [hdr("🌐 ANÁLISIS DE DOMINIO"), kv("Dominio", r["target"])]
    rd = d["rdap"]
    o.append(sec("RDAP / registro"))
    if rd.get("available"):
        if rd.get("registrar"):
            o.append(kv("  Registrador", rd["registrar"]))
        ev = rd.get("events", {})
        for k, lbl in (("registration", "Creación"), ("expiration", "Expiración"), ("last changed", "Última modificación")):
            if ev.get(k):
                o.append(kv(f"  {lbl}", ev[k]))
        if rd.get("status"):
            o.append(kv("  Estado", ", ".join(rd["status"])))
        if rd.get("nameservers"):
            o.append(kv("  Nameservers", ", ".join(rd["nameservers"][:6])))
    else:
        o.append(f"{C.YELLOW}  ⚠️ {rd.get('note', 'No disponible')}{C.RESET}")
    o.append(sec("Registros DNS"))
    for t in ("A", "AAAA", "CNAME", "MX", "NS", "CAA"):
        vals = d["dns"].get(t) or []
        o.append(f"{C.WHITE}  {t:<6}{C.RESET}{C.WHITE if vals else C.GRAY}{', '.join(vals[:6]) if vals else '—'}")
    txt = d["dns"].get("TXT") or []
    o.append(f"{C.WHITE}  TXT   {C.RESET}{C.GRAY if not txt else C.WHITE}{'—' if not txt else ''}")
    for t in txt[:8]:
        o.append(f"{C.GRAY}        {t[:110]}{C.RESET}")
    a = d["email_auth"]
    o.append(sec("Seguridad de correo"))
    o.append(f"{C.WHITE}  SPF {_yn(a['spf'])} {a['spf_policy'] or ''}   DMARC {_yn(a['dmarc'])} {a['dmarc_policy'] or ''}"
             f"   DKIM {_yn(a['dkim_selectors'])}")
    sd = d.get("subdomains")
    if sd is not None:
        o.append(sec("Subdominios (Certificate Transparency / crt.sh)"))
        if sd.get("ok"):
            subs = sd["subdomains"]
            o.append(kv("  Total", len(subs)))
            o += [f"{C.WHITE}  • {s}" for s in subs[:40]]
            if len(subs) > 40:
                o.append(f"{C.GRAY}  ... y {len(subs) - 40} más (usa --json para verlos todos){C.RESET}")
        else:
            o.append(f"{C.YELLOW}  ⚠️ {sd.get('note')}{C.RESET}")
    wb = d.get("wayback")
    if wb is not None:
        o.append(sec("Wayback Machine"))
        snap = (wb or {}).get("closest")
        o.append(f"{C.WHITE}  {snap['url'] + ' (' + snap['timestamp'] + ')' if snap else 'Sin capturas'}")
    return "\n".join(o) + C.RESET


def render_ip(r: Dict[str, Any]) -> str:
    d = r["data"]
    o = [hdr("📡 ANÁLISIS DE IP"), kv("IP", r["target"]), kv("Versión", f"IPv{d['version']}"),
         kv("DNS inverso", ", ".join(d["reverse_dns"]) or "—")]
    if d["rdap"]:
        for k, lbl in (("name", "Red"), ("handle", "Handle"), ("country", "País"),
                       ("range", "Rango"), ("type", "Tipo")):
            if d["rdap"].get(k):
                o.append(kv(lbl, d["rdap"][k]))
    else:
        o.append(f"{C.YELLOW}RDAP no disponible{C.RESET}")
    return "\n".join(o) + C.RESET


def render_user(r: Dict[str, Any]) -> str:
    if "error" in r:
        return f"\n{C.RED}❌ [{r['engine']}] {r['error']}{C.RESET}"
    o = [hdr(f"👤 USERNAME - {r['engine']}"), kv("Username", r["target"])]
    if "checked" in r:
        o.append(kv("Sitios comprobados", r["checked"]))
        o.append(kv("Coincidencias", f"{len(r['found'])} fiables, {len(r['possible'])} posibles, "
                                      f"{len(r['inconclusive'])} no concluyentes, {r['not_found']} sin perfil"))
    else:
        o.append(kv("Encontrado en", f"{len(r['found'])} plataformas"))
    if r["found"]:
        o.append(sec("✅ Perfiles encontrados"))
        for i, p in enumerate(r["found"], 1):
            o.append(f"{C.GREEN}[{i}]{C.RESET} {C.WHITE}{p['name']}{C.RESET}  {C.GRAY}{p['url']}{C.RESET}")
    if r.get("possible"):
        o.append(sec("🟡 Posibles (verificar a mano)"))
        o += [f"{C.YELLOW}  • {p['name']}{C.RESET}  {C.GRAY}{p['url']}{C.RESET}" for p in r["possible"]]
    if r.get("inconclusive"):
        o.append(sec("⚪ No concluyentes (bloqueo, login obligatorio o respuesta idéntica para cualquier usuario)"))
        o.append(f"{C.GRAY}  {', '.join(p['name'] for p in r['inconclusive'])}{C.RESET}")
    if not r["found"] and not r.get("possible"):
        o.append(f"\n{C.YELLOW}⚠️ No se encontraron perfiles fiables{C.RESET}")
    if r.get("raw_output"):
        o.append(sec("Salida cruda"))
        o.append(f"{C.GRAY}{r['raw_output']}{C.RESET}")
    return "\n".join(o) + C.RESET


def render_dorks(r: Dict[str, Any]) -> str:
    o = [hdr("🔎 DORKS (se abren manualmente)"), kv("Objetivo", f"{r['target']} ({r['kind']})")]
    for q in r["queries"]:
        o.append(f"{C.WHITE}  {q['q']}{C.RESET}\n{C.GRAY}    {q['url']}{C.RESET}")
    return "\n".join(o)


# ==========================================================
# ORQUESTACIÓN
# ==========================================================
tracker = UsernameTracker()
ANALYZERS = {"email": EmailAnalyzer(), "phone": PhoneAnalyzer(), "domain": DomainAnalyzer(), "ip": IPAnalyzer()}


def execute(kind: str, target: str, a: argparse.Namespace) -> List[Dict[str, Any]]:
    target = target.strip()
    if kind == "auto":
        kind = detect_type(target)
        if kind == "username":
            target = target.lstrip("@")
        elif kind == "domain" and "." in target and getattr(a, "_hint", True):
            print(f"{C.GRAY}(Interpretado como dominio. Si es un username usa 'user' o '@{target}'){C.RESET}",
                  file=sys.stderr)
    if not getattr(a, "no_log", False):
        audit(kind, target)
    if kind == "dorks":
        return [make_dorks(target)]
    if kind == "username":
        engine = getattr(a, "engine", "lyra")
        engines = ["lyra", "maigret", "sherlock"] if engine == "all" else [engine]
        out = []
        for e in engines:
            if e == "lyra":
                out.append(tracker.track_lyra(target, category=getattr(a, "category", None),
                                              threads=getattr(a, "threads", 20)))
            elif e == "maigret":
                out.append(tracker.track_maigret(target, top_sites=getattr(a, "top_sites", 500),
                                                 tool_timeout=getattr(a, "tool_timeout", 900)))
            else:
                out.append(tracker.track_sherlock(target, tool_timeout=getattr(a, "tool_timeout", 900)))
        return out
    res = ANALYZERS[kind].analyze(target, region=getattr(a, "region", None), fast=getattr(a, "fast", False))
    if kind == "email" and getattr(a, "pivot", False) and "error" not in res:
        cands = res["data"]["username_candidates"]
        if cands:
            res["pivot"] = tracker.track_lyra(cands[0], threads=getattr(a, "threads", 20))
    return [res]


def emit(results: List[Dict[str, Any]], a: argparse.Namespace) -> None:
    if getattr(a, "json", False):
        text = json.dumps(results if len(results) > 1 else results[0], ensure_ascii=False, indent=2, default=str)
    else:
        text = "\n".join(render(r) for r in results)
    print(text)
    out = getattr(a, "output", None)
    if out:
        try:
            Path(out).write_text(ANSI_RE.sub("", text) + "\n", encoding="utf-8")
            print(f"{C.GREEN}💾 Guardado en {out}{C.RESET}", file=sys.stderr)
        except OSError as e:
            print(f"{C.RED}No se pudo guardar: {e}{C.RESET}", file=sys.stderr)


# ==========================================================
# MENÚ INTERACTIVO
# ==========================================================
def default_args(**kw: Any) -> argparse.Namespace:
    base = dict(json=False, output=None, no_log=False, engine="lyra", category=None, threads=20,
                top_sites=500, tool_timeout=900, region=None, fast=False, pivot=False)
    base.update(kw)
    return argparse.Namespace(**base)


def banner() -> None:
    mg = "✅" if tracker.maigret else "❌"
    sh = "✅" if tracker.sherlock else "❌"
    print(f"""
{C.ORANGE}   ██╗  ██╗   ██╗██████╗  █████╗
   ██║  ╚██╗ ██╔╝██╔══██╗██╔══██╗
   ██║   ╚████╔╝ ██████╔╝███████║
   ██║    ╚██╔╝  ██╔══██╗██╔══██║
   ███████╗██║   ██║  ██║██║  ██║
   ╚══════╝╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝{C.RESET}
{C.CYAN}          ✧  L Y R A  P R O  v{__version__}  ✧{C.RESET}
{C.YELLOW}      🔍 OSINT pasivo · fuentes públicas · uso ético{C.RESET}
{C.WHITE}      📊 {len(SITES)} sitios (motor LYRA con calibración)
      {mg} Maigret    {sh} Sherlock{C.RESET}
{C.GRAY}      Sin login · sin envío de mensajes · sin sondeo SMTP{C.RESET}""")


def interactive() -> None:
    items = [("1", "📱 Teléfono", "phone"), ("2", "📧 Email", "email"), ("3", "🌐 Dominio", "domain"),
             ("4", "📡 IP", "ip"), ("5", "👤 Username (LYRA)", "user_lyra"),
             ("6", "⚡ Username (Maigret)", "user_maigret"), ("7", "⚡ Username (Sherlock)", "user_sherlock"),
             ("8", "🤖 Automático", "auto"), ("9", "🔎 Dorks", "dorks"),
             ("10", "🔧 Instalar Maigret/Sherlock", "install"), ("11", "🧹 Limpiar caché", "cache"),
             ("0", "🚪 Salir", "exit")]
    while True:
        os.system("cls" if os.name == "nt" else "clear")
        banner()
        print(f"\n{C.CYAN}{C.BOLD}  MENÚ{C.RESET}")
        for k, label, _ in items:
            print(f"  {C.ORANGE}[{k}]{C.RESET} {label}")
        choice = input(f"\n{C.ORANGE}Elige: {C.RESET}").strip()
        action = next((x[2] for x in items if x[0] == choice), None)
        if action in (None,):
            continue
        if action == "exit":
            print(f"{C.GREEN}👋 ¡Hasta luego!{C.RESET}")
            return
        try:
            if action == "install":
                sel = input("¿Cuál? [maigret/sherlock/all]: ").strip().lower() or "all"
                install_tools(list(PACKAGES) if sel == "all" else [sel] if sel in PACKAGES else [])
                tracker.refresh_tools()
            elif action == "cache":
                cache.clear()
                print(f"{C.GREEN}Caché vaciada{C.RESET}")
            else:
                target = input(f"{C.WHITE}Objetivo: {C.RESET}").strip()
                if target:
                    kind = "username" if action.startswith("user_") else action
                    a = default_args(engine=action.split("_")[1] if action.startswith("user_") else "lyra")
                    if kind == "phone" and not target.startswith("+"):
                        a.region = input("Región (ej. ES) o vacío: ").strip() or None
                    print(f"\n{C.GRAY}Analizando...{C.RESET}")
                    emit(execute("auto" if action == "auto" else kind, target, a), a)
        except KeyboardInterrupt:
            print(f"\n{C.YELLOW}Cancelado{C.RESET}")
        input(f"\n{C.GRAY}Enter para continuar...{C.RESET}")


# ==========================================================
# CLI
# ==========================================================
def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="salida en JSON")
    common.add_argument("-o", "--output", help="guardar resultado en archivo")
    common.add_argument("-f", "--file", help="archivo con un objetivo por línea")
    common.add_argument("--no-color", action="store_true")
    common.add_argument("--no-log", action="store_true", help="no registrar en audit.log")

    p = argparse.ArgumentParser(prog="lyra_pro", description="LYRA PRO - OSINT pasivo y ético")
    sub = p.add_subparsers(dest="cmd")
    for name, helptxt in (("email", "analizar email"), ("phone", "analizar teléfono"),
                          ("domain", "analizar dominio"), ("ip", "analizar IP"),
                          ("user", "buscar username"), ("auto", "detectar tipo automáticamente"),
                          ("dorks", "generar dorks de búsqueda")):
        sp = sub.add_parser(name, parents=[common], help=helptxt)
        sp.add_argument("target", nargs="?")
        if name == "phone":
            sp.add_argument("--region", help="región por defecto si no hay prefijo (ej. ES)")
        if name == "domain":
            sp.add_argument("--fast", action="store_true", help="omitir crt.sh y Wayback")
        if name == "email":
            sp.add_argument("--pivot", action="store_true", help="buscar el username derivado del email")
        if name in ("user", "auto", "email"):
            sp.add_argument("--threads", type=int, default=20)
        if name in ("user", "auto"):
            sp.add_argument("--engine", choices=["lyra", "maigret", "sherlock", "all"], default="lyra")
            sp.add_argument("--category", choices=CATEGORIES, help="limitar motor LYRA a una categoría")
            sp.add_argument("--top-sites", type=int, default=500, help="Maigret: nº de sitios top")
            sp.add_argument("--tool-timeout", type=int, default=900)
        if name == "auto":
            sp.add_argument("--region")
            sp.add_argument("--fast", action="store_true")
            sp.add_argument("--pivot", action="store_true")
    ins = sub.add_parser("install", help="instalar Maigret/Sherlock en un venv aislado")
    ins.add_argument("which", nargs="?", choices=["maigret", "sherlock", "all"], default="all")
    ca = sub.add_parser("cache", help="gestionar caché")
    ca.add_argument("action", choices=["clear"])
    sub.add_parser("menu", help="menú interactivo")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if getattr(args, "no_color", False):
        set_color(False)
    try:
        if args.cmd in (None, "menu"):
            interactive()
            return 0
        if args.cmd == "install":
            install_tools(list(PACKAGES) if args.which == "all" else [args.which])
            return 0
        if args.cmd == "cache":
            cache.clear()
            print("Caché vaciada")
            return 0
        targets: List[str] = [args.target] if args.target else []
        if args.file:
            try:
                targets += [ln.strip() for ln in Path(args.file).read_text(encoding="utf-8").splitlines()
                            if ln.strip() and not ln.startswith("#")]
            except OSError as e:
                print(f"{C.RED}No se pudo leer {args.file}: {e}{C.RESET}", file=sys.stderr)
                return 2
        if not targets:
            parser.error("indica un objetivo o usa -f archivo.txt")
        kind = "username" if args.cmd == "user" else args.cmd
        results: List[Dict[str, Any]] = []
        for t in targets:
            results += execute(kind, t, args)
        emit(results, args)
        return 0
    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}⚠️ Interrumpido{C.RESET}", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
