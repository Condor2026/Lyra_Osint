#!/usr/bin/env python3
# ==========================================================
# LYRA PRO v3.1 - OSINT PASIVO DE FUENTES PÚBLICAS
# By: Condor2026
# ----------------------------------------------------------
# Solo consulta información pública (DNS, RDAP, logs de
# transparencia de certificados, perfiles públicos, etc.).
# No envía mensajes, no sondea servidores de correo, no hace
# login ni usa APIs privadas. Úsalo solo de forma legal y ética.
#
# Dependencias:  pip install requests dnspython phonenumbers
# Uso:
#   python lyra_pro.py                      -> menú interactivo
#   python lyra_pro.py email  a@b.com [--pivot] [--breaches]
#   python lyra_pro.py phone  +34612345678  [--region ES]
#   python lyra_pro.py domain ejemplo.com   [--fast]
#   python lyra_pro.py ip     8.8.8.8
#   python lyra_pro.py user   alguien [--engine lyra|maigret|sherlock|all]
#   python lyra_pro.py auto   <objetivo>
#   python lyra_pro.py dorks  <objetivo>
#   python lyra_pro.py variants "Nombre Apellido" [--plain]
#   python lyra_pro.py doctor | history | menu
#   python lyra_pro.py install [maigret|sherlock|all]
#   python lyra_pro.py cache clear
# Opciones comunes: --json  -o informe.html|.md|.json|.txt  -f LISTA.txt  --no-color  --no-log
# Claves opcionales (variables de entorno, nunca por argumento): HIBP_API_KEY, SHODAN_API_KEY
# ==========================================================
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import html as html_lib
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
import unicodedata
import venv
from dataclasses import dataclass
from datetime import datetime, timezone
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

__version__ = "3.1"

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


def http_get(url: str, timeout: Tuple[int, int] = (5, 12), max_bytes: int = 250_000,
             headers: Optional[Dict[str, str]] = None) -> Resp:
    """GET con límite de tamaño y de redirecciones. Nunca lanza excepciones."""
    s = requests.Session()
    s.max_redirects = 5
    s.headers.update(HEADERS)
    if headers:
        s.headers.update(headers)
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
# UTILIDADES COMUNES DE ANÁLISIS
# ==========================================================
try:
    from zoneinfo import ZoneInfo
except ImportError:  # Python < 3.9
    ZoneInfo = None  # type: ignore


def local_time(tzname: str) -> Optional[str]:
    if not ZoneInfo or not tzname or tzname.startswith("Etc/"):
        return None
    try:
        return datetime.now(ZoneInfo(tzname)).strftime("%H:%M (%a %d %b)")
    except Exception:
        return None


def parse_date(s: Any) -> Optional[datetime]:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def days_since(s: Any) -> Optional[int]:
    d = parse_date(s)
    return (datetime.now(timezone.utc) - d).days if d else None


def days_until(s: Any) -> Optional[int]:
    d = parse_date(s)
    return (d - datetime.now(timezone.utc)).days if d else None


def obs(level: str, text: str) -> Dict[str, str]:
    """level: bad | warn | info | ok"""
    return {"level": level, "text": text}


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
FREE_PROVIDERS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.es", "live.com", "msn.com",
    "yahoo.com", "yahoo.es", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net",
    "aol.com", "mail.com", "zoho.com", "yandex.com", "yandex.ru", "tutanota.com", "tuta.com",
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


def mail_extras(domain: str) -> Dict[str, bool]:
    """Estándares modernos de correo: MTA-STS, TLS-RPT y BIMI (solo registros DNS)."""
    return {
        "mta_sts": any(t.lower().startswith("v=stsv1") for t in dns_txt(f"_mta-sts.{domain}")),
        "tls_rpt": any(t.lower().startswith("v=tlsrptv1") for t in dns_txt(f"_smtp._tls.{domain}")),
        "bimi": any(t.lower().startswith("v=bimi1") for t in dns_txt(f"default._bimi.{domain}")),
    }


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


def pgp_lookup(email: str) -> Dict[str, Any]:
    """¿Hay clave PGP publicada (y verificada por su titular) en keys.openpgp.org?"""
    r = http_get(f"https://keys.openpgp.org/vks/v1/by-email/{quote(email)}", timeout=(5, 10))
    return {"found": r.status == 200 and "BEGIN PGP PUBLIC KEY" in r.text, "checked": r.status in (200, 404)}


def github_lookup(email: str) -> Dict[str, Any]:
    """Cuentas de GitHub que muestran públicamente este email en su perfil."""
    r = http_get("https://api.github.com/search/users?q=" + quote(email) + "+in:email", timeout=(5, 10),
                 headers={"Accept": "application/vnd.github+json"})
    if r.status == 200:
        try:
            items = json.loads(r.text).get("items", [])
            return {"checked": True, "users": [{"login": i.get("login"), "url": i.get("html_url")} for i in items[:5]]}
        except ValueError:
            pass
    if r.status in (403, 429):
        return {"checked": False, "users": [], "note": "límite de la API de GitHub alcanzado"}
    return {"checked": r.status == 200, "users": []}


def hibp_lookup(email: str) -> Dict[str, Any]:
    """Have I Been Pwned (servicio autorizado). Requiere tu propia clave en HIBP_API_KEY."""
    key = os.environ.get("HIBP_API_KEY")
    if not key:
        return {"enabled": False, "note": "Define la variable de entorno HIBP_API_KEY (https://haveibeenpwned.com/API/Key)"}
    r = http_get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}?truncateResponse=false",
                 timeout=(6, 15), headers={"hibp-api-key": key, "user-agent": "LYRA-OSINT"})
    if r.status == 404:
        return {"enabled": True, "breaches": []}
    if r.status == 200:
        try:
            return {"enabled": True, "breaches": [
                {"name": b.get("Name"), "date": b.get("BreachDate"), "data": b.get("DataClasses", [])}
                for b in json.loads(r.text)]}
        except ValueError:
            pass
    return {"enabled": True, "error": {401: "clave inválida", 429: "límite de peticiones"}.get(r.status, f"HTTP {r.status}")}


def email_observations(d: Dict[str, Any]) -> List[Dict[str, str]]:
    o: List[Dict[str, str]] = []
    free = d["domain"] in FREE_PROVIDERS
    if not d["mx"]:
        o.append(obs("bad", "El dominio no tiene registros MX: no puede recibir correo (email casi seguro inexistente)"))
    if d["disposable"]:
        o.append(obs("warn", "Dominio de correo desechable/temporal"))
    o.append(obs("info", "Proveedor de correo gratuito/personal" if free else "Dominio propio (posible empresa u organización)"))
    if d["role_account"]:
        o.append(obs("info", "Cuenta genérica o de rol: no identifica a una persona concreta"))
    age = d.get("domain_age_days")
    if age is not None and not free:
        o.append(obs("warn" if age < 90 else "info", f"Dominio registrado hace {age} días"))
    a = d["auth"]
    if not free and d["mx"]:
        if not a["spf"]:
            o.append(obs("warn", "Sin SPF: más fácil de suplantar"))
        if not a["dmarc"]:
            o.append(obs("warn", "Sin DMARC: sin política contra suplantación"))
        elif a["dmarc_policy"] == "none":
            o.append(obs("info", "DMARC en modo monitor (p=none): no bloquea suplantaciones"))
        else:
            o.append(obs("ok", f"DMARC con política '{a['dmarc_policy']}'"))
    if d["gravatar"].get("found"):
        o.append(obs("info", "Tiene perfil público en Gravatar"))
    if d["github"].get("users"):
        o.append(obs("info", "Aparece como email público en cuentas de GitHub"))
    if d["pgp"].get("found"):
        o.append(obs("info", "Tiene clave PGP publicada y verificada"))
    return o


class EmailAnalyzer:
    def analyze(self, email: str, breaches: bool = False, **_: Any) -> Dict[str, Any]:
        email = email.strip().lower()
        if not EMAIL_RE.match(email):
            return {"type": "email", "target": email, "error": "Email inválido"}
        if not HAS_DNS:
            return {"type": "email", "target": email, "error": "Falta dnspython (pip install dnspython)"}
        key = f"email_v31_{email}"
        res = cache.get(key)
        if not res:
            local, domain = email.rsplit("@", 1)
            with cf.ThreadPoolExecutor(max_workers=7) as ex:
                f = {n: ex.submit(fn, a) for n, fn, a in (
                    ("mx", dns_mx, domain), ("auth", email_auth, domain), ("extras", mail_extras, domain),
                    ("grav", gravatar_lookup, email), ("pgp", pgp_lookup, email),
                    ("gh", github_lookup, email), ("rdap", rdap_domain, domain))}
                mx, auth, extras, grav, pgp, gh, rd = (f[k].result() for k in ("mx", "auth", "extras", "grav", "pgp", "gh", "rdap"))
            provider = next((name for needle, name in MX_PROVIDERS
                             if any(needle in m["exchange"].lower() for m in mx)), None)
            base = re.sub(r"\+.*$", "", local)  # quita alias +tag
            cands = sorted(c for c in {base, base.replace(".", ""), base.replace(".", "_")} if USERNAME_RE.match(c))
            data = {"local": local, "domain": domain, "alias_tag": "+" in local,
                    "role_account": base in ROLE_ACCOUNTS, "free_provider": domain in FREE_PROVIDERS,
                    "username_candidates": cands, "mx": mx, "provider": provider,
                    "disposable": domain in DISPOSABLE, "auth": auth, "extras": extras,
                    "gravatar": grav, "pgp": pgp, "github": gh,
                    "domain_registered": (rd.get("events") or {}).get("registration"),
                    "domain_age_days": days_since((rd.get("events") or {}).get("registration"))}
            res = {"type": "email", "target": email, "timestamp": now(), "data": data,
                   "observations": email_observations(data)}
            cache.set(key, res, 3600)
        if breaches:  # las brechas NUNCA se guardan en caché
            res = {**res, "data": {**res["data"], "breaches": hibp_lookup(email)}}
        return res


# ==========================================================
# TELÉFONO (datos locales de libphonenumber: 100% offline y pasivo)
# ==========================================================
PHONE_RISK = {
    "PREMIUM_RATE": ("warn", "Tarifa premium: llamar o enviar SMS puede tener un coste elevado"),
    "SHARED_COST": ("info", "Coste compartido: la llamada puede tener un coste especial"),
    "VOIP": ("warn", "Número VoIP: fácil de obtener y poco trazable; habitual en spam/fraude, pero también en empresas"),
    "TOLL_FREE": ("info", "Número gratuito: típico de atención al cliente de empresas"),
    "PERSONAL_NUMBER": ("info", "Número personal redirigible"),
    "UAN": ("info", "Número de acceso universal (centralita corporativa)"),
    "VOICEMAIL": ("info", "Buzón de voz"),
    "PAGER": ("info", "Buscapersonas"),
}


class PhoneAnalyzer:
    def analyze(self, number: str, region: Optional[str] = None, **_: Any) -> Dict[str, Any]:
        if not HAS_PHONE:
            return {"type": "phone", "target": number, "error": "Falta phonenumbers (pip install phonenumbers)"}
        try:
            p = phonenumbers.parse(number.strip(), region.upper() if region else None)
        except phonenumbers.NumberParseException as e:
            return {"type": "phone", "target": number,
                    "error": f"No se pudo interpretar el número ({e}). Usa formato +CÓDIGO... o --region ES"}

        def safe(fn: Any, default: Any = None) -> Any:
            try:
                return fn()
            except Exception:
                return default

        pnf = phonenumbers.PhoneNumberFormat
        tipos = {v: k for k, v in vars(phonenumbers.PhoneNumberType).items() if k.isupper()}
        reasons = {v: k for k, v in vars(phonenumbers.ValidationResult).items() if k.isupper()}
        valid = phonenumbers.is_valid_number(p)
        line_type = tipos.get(phonenumbers.number_type(p), "UNKNOWN")
        reg = phonenumbers.region_code_for_number(p)
        tzs = [t for t in safe(lambda: list(pn_timezone.time_zones_for_number(p)), []) if t != "Etc/Unknown"]
        data = {
            "valid": valid,
            "possible": phonenumbers.is_possible_number(p),
            "possible_reason": reasons.get(safe(lambda: phonenumbers.is_possible_number_with_reason(p)), "?"),
            "e164": phonenumbers.format_number(p, pnf.E164),
            "international": phonenumbers.format_number(p, pnf.INTERNATIONAL),
            "national": phonenumbers.format_number(p, pnf.NATIONAL),
            "rfc3966": phonenumbers.format_number(p, pnf.RFC3966),
            "region": reg, "country_code": p.country_code,
            "country_name": safe(lambda: geocoder.country_name_for_number(p, "es")) or None,
            "carrier": safe(lambda: carrier.name_for_number(p, "es")) or None,
            "location": safe(lambda: geocoder.description_for_number(p, "es")) or None,
            "timezones": tzs,
            "local_times": [{"tz": t, "now": local_time(t)} for t in tzs[:3] if local_time(t)],
            "line_type": line_type,
            "dialable_internationally": safe(lambda: phonenumbers.can_be_internationally_dialled(p)),
            "portable_region": safe(lambda: carrier.is_mobile_number_portable_region(reg)),
            "digits": len(str(p.national_number)),
        }
        o: List[Dict[str, str]] = []
        if not valid:
            o.append(obs("bad" if not data["possible"] else "warn",
                         f"Número no válido en el plan de numeración ({data['possible_reason']})"))
        if line_type in PHONE_RISK:
            o.append(obs(*PHONE_RISK[line_type]))
        if data["portable_region"]:
            o.append(obs("info", "En esta región se permite portabilidad: el operador real puede ser distinto al original"))
        if not data["carrier"]:
            o.append(obs("info", "Sin datos de operador para este rango (normal en fijos o números nuevos)"))
        o.append(obs("info", "Estos datos describen la numeración, NO al titular ni la ubicación del dispositivo"))
        return {"type": "phone", "target": number, "timestamp": now(), "data": data, "observations": o}


# ==========================================================
# DOMINIO / IP
# ==========================================================
NS_HINTS = [("cloudflare.com", "Cloudflare"), ("awsdns", "AWS Route 53"), ("azure-dns", "Azure DNS"),
            ("googledomains.com", "Google Domains"), ("domaincontrol.com", "GoDaddy"), ("godaddy", "GoDaddy"),
            ("registrar-servers.com", "Namecheap"), ("digitalocean.com", "DigitalOcean"), ("hetzner", "Hetzner"),
            ("ovh.net", "OVH"), ("dnsimple.com", "DNSimple"), ("nsone.net", "NS1"), ("ultradns", "UltraDNS"),
            ("akam.net", "Akamai"), ("ionos", "IONOS"), ("gandi.net", "Gandi"), ("wixdns.net", "Wix"),
            ("squarespace", "Squarespace"), ("vercel-dns.com", "Vercel"), ("netlify", "Netlify")]
SPF_HINTS = [("_spf.google.com", "Google Workspace"), ("spf.protection.outlook.com", "Microsoft 365"),
             ("sendgrid.net", "SendGrid"), ("mailgun.org", "Mailgun"), ("amazonses.com", "Amazon SES"),
             ("servers.mcsv.net", "Mailchimp"), ("mandrillapp.com", "Mandrill"), ("zoho.", "Zoho"),
             ("salesforce.com", "Salesforce"), ("hubspot", "HubSpot"), ("zendesk.com", "Zendesk"),
             ("freshdesk", "Freshdesk"), ("postmarkapp.com", "Postmark"), ("sparkpostmail.com", "SparkPost"),
             ("mailjet.com", "Mailjet"), ("protonmail.ch", "Proton Mail"), ("secureserver.net", "GoDaddy Mail")]
TXT_HINTS = [("google-site-verification", "Google Search Console/Workspace"), ("ms=ms", "Microsoft 365"),
             ("atlassian-domain-verification", "Atlassian"), ("facebook-domain-verification", "Meta"),
             ("apple-domain-verification", "Apple"), ("docusign", "DocuSign"), ("stripe-verification", "Stripe"),
             ("slack-domain-verification", "Slack"), ("adobe-idp-site-verification", "Adobe"),
             ("onetrust", "OneTrust"), ("cloudflare-verify", "Cloudflare"), ("openai-domain-verification", "OpenAI"),
             ("mongodb-site-verification", "MongoDB"), ("twilio-domain-verification", "Twilio"),
             ("keybase-site-verification", "Keybase"), ("yandex-verification", "Yandex"),
             ("pinterest-site-verification", "Pinterest"), ("shopify", "Shopify"), ("zoom", "Zoom"),
             ("_github-pages-challenge", "GitHub Pages"), ("hubspot", "HubSpot"), ("miro-verification", "Miro")]


def detect_tech(records: Dict[str, List[str]], auth: Dict[str, Any]) -> List[str]:
    """Infiere servicios usados por el dominio a partir de registros DNS públicos."""
    found = set()
    ns = " ".join(records.get("NS", [])).lower()
    found |= {name for needle, name in NS_HINTS if needle in ns}
    spf = (auth.get("spf") or "").lower()
    found |= {name for needle, name in SPF_HINTS if needle in spf}
    txt = " ".join(records.get("TXT", [])).lower()
    found |= {name for needle, name in TXT_HINTS if needle in txt}
    return sorted(found)


def asn_lookup(ip: str) -> Dict[str, Any]:
    """ASN, prefijo y organización vía DNS de Team Cymru (consulta DNS pura, pasiva)."""
    key = f"asn_{ip}"
    c = cache.get(key)
    if c:
        return c
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    if addr.version == 4:
        q = ".".join(reversed(str(addr).split("."))) + ".origin.asn.cymru.com"
    else:
        q = ".".join(reversed(addr.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
    txt = dns_txt(q)
    if not txt:
        return {}
    f = [x.strip() for x in txt[0].split("|")]
    out: Dict[str, Any] = {"asn": f[0].split()[0] if f and f[0] else None,
                           "prefix": f[1] if len(f) > 1 else None,
                           "country": f[2] if len(f) > 2 else None,
                           "registry": f[3] if len(f) > 3 else None}
    if out["asn"]:
        n = dns_txt(f"AS{out['asn']}.asn.cymru.com")
        if n:
            out["org"] = [x.strip() for x in n[0].split("|")][-1]
    cache.set(key, out, 86400)
    return out


def is_tor_exit(ip: str) -> Optional[bool]:
    lst = cache.get("tor_exit_list")
    if lst is None:
        r = http_get("https://check.torproject.org/torbulkexitlist", timeout=(5, 15), max_bytes=600_000)
        if r.status != 200:
            return None
        lst = [x.strip() for x in r.text.splitlines() if x.strip() and not x.startswith("#")]
        cache.set("tor_exit_list", lst, 3600)
    return ip in lst


def shodan_host(ip: str) -> Optional[Dict[str, Any]]:
    """Datos ya indexados públicamente por Shodan (no escanea). Requiere SHODAN_API_KEY propia."""
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        return None
    r = http_get(f"https://api.shodan.io/shodan/host/{quote(ip)}?key={quote(key)}", timeout=(6, 20))
    if r.status == 404:
        return {"found": False}
    if r.status != 200:
        return {"error": f"HTTP {r.status}"}
    try:
        j = json.loads(r.text)
    except ValueError:
        return {"error": "respuesta inválida"}
    return {"found": True, "org": j.get("org"), "isp": j.get("isp"), "os": j.get("os"),
            "ports": sorted(j.get("ports", [])), "hostnames": j.get("hostnames", []), "tags": j.get("tags", []),
            "products": sorted({d.get("product") for d in j.get("data", []) if d.get("product")}),
            "last_update": j.get("last_update")}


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
    """Subdominios y estadísticas desde Certificate Transparency (crt.sh)."""
    key = f"ct_v31_{domain}"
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
    subs, issuers, starts, wildcard = set(), {}, [], False
    for row in rows:
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lower()
            wildcard = wildcard or n.startswith("*.")
            n = n.lstrip("*.")
            if n == domain or n.endswith("." + domain):
                subs.add(n)
        m = re.search(r"O=([^,]+)", str(row.get("issuer_name", "")))
        if m:
            issuers[m.group(1).strip('"')] = issuers.get(m.group(1).strip('"'), 0) + 1
        if row.get("not_before"):
            starts.append(str(row["not_before"]))
    out = {"ok": True, "subdomains": sorted(subs), "certificates": len(rows), "wildcard": wildcard,
           "first_cert": min(starts) if starts else None, "last_cert": max(starts) if starts else None,
           "issuers": dict(sorted(issuers.items(), key=lambda x: -x[1])[:5])}
    cache.set(key, out, 6 * 3600)
    return out


def wayback(domain: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": False, "closest": None, "first_capture": None}
    r = http_get(f"https://archive.org/wayback/available?url={quote(domain)}", timeout=(5, 12))
    try:
        out["closest"] = json.loads(r.text).get("archived_snapshots", {}).get("closest")
        out["ok"] = True
    except ValueError:
        pass
    r2 = http_get(f"https://web.archive.org/cdx/search/cdx?url={quote(domain)}&output=json&limit=1&fl=timestamp",
                  timeout=(5, 15))
    try:
        rows = json.loads(r2.text)
        if len(rows) > 1:
            out["first_capture"] = rows[1][0]
    except (ValueError, IndexError, TypeError):
        pass
    return out


def domain_observations(d: Dict[str, Any]) -> List[Dict[str, str]]:
    o: List[Dict[str, str]] = []
    dns_r, a, rd = d["dns"], d["email_auth"], d["rdap"]
    has_mail = bool(dns_r.get("MX"))
    if not dns_r.get("A") and not dns_r.get("AAAA") and not has_mail:
        o.append(obs("warn", "Sin registros A/AAAA ni MX: dominio inactivo, sin uso o inexistente"))
    if has_mail:
        if not a["spf"]:
            o.append(obs("warn", "Sin SPF"))
        elif a["spf_policy"] and "PERMISIVO" in a["spf_policy"]:
            o.append(obs("bad", "SPF permisivo (+all): cualquiera puede enviar correo en su nombre"))
        if not a["dmarc"]:
            o.append(obs("warn", "Sin DMARC"))
        elif a["dmarc_policy"] == "none":
            o.append(obs("info", "DMARC solo en monitor (p=none)"))
        else:
            o.append(obs("ok", f"DMARC con política '{a['dmarc_policy']}'"))
        if not d["mail_extras"]["mta_sts"]:
            o.append(obs("info", "Sin MTA-STS (cifrado SMTP no forzado)"))
    o.append(obs("ok", "DNSSEC activado") if d["dnssec"] else obs("info", "Sin DNSSEC"))
    if not dns_r.get("CAA"):
        o.append(obs("info", "Sin registros CAA: cualquier CA puede emitir certificados"))
    ev = rd.get("events") or {}
    age, left = days_since(ev.get("registration")), days_until(ev.get("expiration"))
    if age is not None:
        o.append(obs("warn" if age < 90 else "info", f"Registrado hace {age} días"))
    if left is not None and left < 30:
        o.append(obs("warn", f"El dominio caduca en {left} días"))
    ct = d.get("subdomains") or {}
    if ct.get("ok"):
        o.append(obs("info", f"{len(ct['subdomains'])} subdominios públicos vistos en certificados"))
    return o


class DomainAnalyzer:
    def analyze(self, domain: str, fast: bool = False, **_: Any) -> Dict[str, Any]:
        domain = normalize_domain(domain)
        if not DOMAIN_RE.match(domain):
            return {"type": "domain", "target": domain, "error": "Dominio inválido"}
        if not HAS_DNS:
            return {"type": "domain", "target": domain, "error": "Falta dnspython (pip install dnspython)"}
        with cf.ThreadPoolExecutor(max_workers=6) as ex:
            f_rdap = ex.submit(rdap_domain, domain)
            f_ct = None if fast else ex.submit(ct_subdomains, domain)
            f_wb = None if fast else ex.submit(wayback, domain)
            f_ex = ex.submit(mail_extras, domain)
            f_sec = ex.submit(lambda: bool(dns_query(domain, "DS")))
            records = {t: dns_simple(domain, t) for t in ("A", "AAAA", "NS", "CNAME", "CAA")}
            records["MX"] = [f"{m['exchange']} (prio {m['preference']})" for m in dns_mx(domain)]
            records["TXT"] = dns_txt(domain)
            auth = email_auth(domain)
            hosting = [{"ip": ip, **asn_lookup(ip)} for ip in (records["A"] + records["AAAA"])[:3]]
            data = {"dns": records, "email_auth": auth, "mail_extras": f_ex.result(), "dnssec": f_sec.result(),
                    "tech": detect_tech(records, auth), "hosting": hosting, "rdap": f_rdap.result(),
                    "subdomains": f_ct.result() if f_ct else None,
                    "wayback": f_wb.result() if f_wb else None}
        return {"type": "domain", "target": domain, "timestamp": now(), "data": data,
                "observations": domain_observations(data)}


class IPAnalyzer:
    def analyze(self, ip: str, **_: Any) -> Dict[str, Any]:
        try:
            addr = ipaddress.ip_address(ip.strip())
        except ValueError:
            return {"type": "ip", "target": ip, "error": "IP inválida"}
        if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
            return {"type": "ip", "target": ip, "error": "IP privada/reservada: no hay datos públicos"}
        s = str(addr)
        with cf.ThreadPoolExecutor(max_workers=4) as ex:
            f_asn = ex.submit(asn_lookup, s)
            f_tor = ex.submit(is_tor_exit, s)
            f_sh = ex.submit(shodan_host, s)
            f_rdap = ex.submit(http_get, f"https://rdap.org/ip/{quote(s)}", (6, 20))
            ptr: List[str] = []
            if HAS_DNS:
                try:
                    ptr = [str(x).rstrip(".") for x in _resolver().resolve(dns.reversename.from_address(s), "PTR")]
                except Exception:
                    pass
            r = f_rdap.result()
            asn, tor, sh = f_asn.result(), f_tor.result(), f_sh.result()
        info: Dict[str, Any] = {}
        if r.status == 200:
            try:
                j = json.loads(r.text)
                info = {"name": j.get("name"), "handle": j.get("handle"), "country": j.get("country"),
                        "range": f"{j.get('startAddress')} - {j.get('endAddress')}", "type": j.get("type")}
            except ValueError:
                pass
        o: List[Dict[str, str]] = []
        if tor:
            o.append(obs("warn", "Es un nodo de salida de Tor (el tráfico no identifica a un usuario concreto)"))
        elif tor is False:
            o.append(obs("ok", "No figura como nodo de salida de Tor"))
        if asn.get("org"):
            o.append(obs("info", f"Pertenece a {asn['org']} (AS{asn.get('asn')})"))
        if sh is None:
            o.append(obs("info", "Para ver puertos/servicios ya indexados define SHODAN_API_KEY (opcional)"))
        o.append(obs("info", "País/red son los del registro (RIR/ASN), no la ubicación física exacta"))
        return {"type": "ip", "target": s, "timestamp": now(), "observations": o,
                "data": {"version": addr.version, "reverse_dns": ptr, "rdap": info, "asn": asn,
                         "tor_exit": tor, "shodan": sh}}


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
    # dev / paquetes / IA
    ("Codeberg", "dev", "https://codeberg.org/{username}"),
    ("HuggingFace", "dev", "https://huggingface.co/{username}"),
    ("PyPI", "dev", "https://pypi.org/user/{username}/"),
    ("npm", "dev", "https://www.npmjs.com/~{username}"),
    ("DockerHub", "dev", "https://hub.docker.com/u/{username}"),
    ("RubyGems", "dev", "https://rubygems.org/profiles/{username}"),
    ("Packagist", "dev", "https://packagist.org/users/{username}/"),
    ("Hackaday", "dev", "https://hackaday.io/{username}"),
    ("ProductHunt", "dev", "https://www.producthunt.com/@{username}"),
    ("HackerOne", "dev", "https://hackerone.com/{username}"),
    ("OpenStreetMap", "dev", "https://www.openstreetmap.org/user/{username}"),
    ("Instructables", "dev", "https://www.instructables.com/member/{username}/"),
    ("Thingiverse", "dev", "https://www.thingiverse.com/{username}/designs"),
    ("SlideShare", "dev", "https://www.slideshare.net/{username}"),
    ("SpeakerDeck", "dev", "https://speakerdeck.com/{username}"),
    # social federado / blogs
    ("Fosstodon", "social", "https://fosstodon.org/@{username}"),
    ("Mas.to", "social", "https://mas.to/@{username}"),
    ("InfoSec.Exchange", "social", "https://infosec.exchange/@{username}"),
    ("LiveJournal", "social", "https://{username}.livejournal.com"),
    ("Imgflip", "social", "https://imgflip.com/user/{username}"),
    # creativos / media
    ("Unsplash", "creative", "https://unsplash.com/@{username}"),
    ("Pexels", "creative", "https://www.pexels.com/@{username}/"),
    ("Giphy", "creative", "https://giphy.com/{username}"),
    ("Gumroad", "creative", "https://{username}.gumroad.com"),
    ("Newgrounds", "creative", "https://{username}.newgrounds.com"),
    ("Audiomack", "media", "https://audiomack.com/{username}"),
    ("Smule", "media", "https://www.smule.com/{username}"),
    ("Genius", "media", "https://genius.com/{username}"),
    ("Speedrun.com", "gaming", "https://www.speedrun.com/users/{username}"),
    ("Archive.org", "pro", "https://archive.org/details/@{username}"),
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
# VARIANTES DE USERNAME A PARTIR DE UN NOMBRE
# ==========================================================
def name_variants(full_name: str, limit: int = 60) -> List[str]:
    s = unicodedata.normalize("NFKD", full_name).encode("ascii", "ignore").decode().lower()
    parts = re.findall(r"[a-z0-9]+", s)
    if not parts:
        return []
    f, l = parts[0], parts[-1]
    cands: List[str] = [f]
    if len(parts) > 1:
        for sp in ("", ".", "_", "-"):
            cands += [f + sp + l, l + sp + f, f[0] + sp + l, f + sp + l[0], l + sp + f[0]]
        cands += [l, f[0] + l, l + f[0]]
        if len(parts) > 2:
            m = parts[1]
            cands += [f + m[0] + l, f + "." + m[0] + "." + l]
    seen, out = set(), []
    for c in cands:
        if c not in seen and len(c) >= 3 and USERNAME_RE.match(c):
            seen.add(c)
            out.append(c)
    return out[:limit]


# ==========================================================
# RENDER (terminal)
# ==========================================================
ICON = {"bad": "🔴", "warn": "🟠", "info": "🔵", "ok": "🟢"}


def _yn(v: Any) -> str:
    return f"{C.GREEN}✅{C.RESET}" if v else f"{C.RED}❌{C.RESET}"


def obs_block(r: Dict[str, Any]) -> str:
    items = r.get("observations")
    if not items:
        return ""
    lines = [sec("Observaciones")]
    lines += [f"{C.WHITE}  {ICON.get(x['level'], '•')} {x['text']}{C.RESET}" for x in items]
    return "\n".join(lines)


def render(r: Dict[str, Any]) -> str:
    if "error" in r:
        return f"\n{C.RED}❌ [{r.get('target', '')}] {r['error']}{C.RESET}"
    fn = {"email": render_email, "phone": render_phone, "domain": render_domain, "ip": render_ip,
          "username": render_user, "dorks": render_dorks, "variants": render_variants}.get(str(r.get("type")))
    if not fn:
        return json.dumps(r, indent=2, ensure_ascii=False, default=str)
    return fn(r) + "\n" + obs_block(r)


def render_email(r: Dict[str, Any]) -> str:
    d = r["data"]
    o = [hdr("📧 ANÁLISIS DE EMAIL"), kv("Email", r["target"]), kv("Dominio", d["domain"])]
    if d.get("domain_registered") and not d["free_provider"]:
        o.append(kv("Dominio registrado", f"{d['domain_registered'][:10]} ({d['domain_age_days']} días)"))
    o.append(sec("Servidores MX"))
    if d["mx"]:
        o += [f"{C.WHITE}  📤 {m['exchange']} (prio {m['preference']})" for m in d["mx"][:5]]
        if d["provider"]:
            o.append(kv("  Proveedor probable", d["provider"]))
    else:
        o.append(f"{C.YELLOW}  ⚠️ Sin registros MX{C.RESET}")
    a, ex = d["auth"], d["extras"]
    o.append(sec("Autenticación del dominio (DNS público)"))
    o.append(f"{C.WHITE}  SPF:   {_yn(a['spf'])} {a['spf_policy'] or ''}")
    o.append(f"{C.WHITE}  DKIM:  {_yn(a['dkim_selectors'])} {', '.join(a['dkim_selectors']) or '(selectores comunes no encontrados)'}")
    o.append(f"{C.WHITE}  DMARC: {_yn(a['dmarc'])} {('política: ' + a['dmarc_policy']) if a['dmarc_policy'] else ''}")
    o.append(f"{C.WHITE}  MTA-STS: {_yn(ex['mta_sts'])}   TLS-RPT: {_yn(ex['tls_rpt'])}   BIMI: {_yn(ex['bimi'])}")
    o.append(sec("Huella pública asociada al email"))
    g = d["gravatar"]
    if g.get("found"):
        o.append(f"{C.GREEN}  ✅ Gravatar{C.RESET}")
        for k, lbl in (("display_name", "Nombre"), ("preferred_username", "Usuario"), ("location", "Ubicación")):
            if g.get(k):
                o.append(kv(f"     {lbl}", g[k]))
        for acc in g.get("accounts", []):
            o.append(f"{C.WHITE}     🔗 {acc.get('name')}: {acc.get('url')}")
    else:
        o.append(f"{C.GRAY}  Gravatar: sin perfil{C.RESET}")
    gh = d["github"]
    if gh.get("users"):
        o.append(f"{C.GREEN}  ✅ GitHub (email público en perfil):{C.RESET}")
        o += [f"{C.WHITE}     🔗 {u['login']}  {C.GRAY}{u['url']}{C.RESET}" for u in gh["users"]]
    else:
        o.append(f"{C.GRAY}  GitHub: {gh.get('note') or 'sin cuentas con este email público'}{C.RESET}")
    o.append(f"{C.WHITE}  PGP (keys.openpgp.org): {_yn(d['pgp'].get('found'))}")
    if "breaches" in d:
        b = d["breaches"]
        o.append(sec("Brechas conocidas (Have I Been Pwned)"))
        if not b.get("enabled"):
            o.append(f"{C.YELLOW}  ⚠️ {b['note']}{C.RESET}")
        elif b.get("error"):
            o.append(f"{C.YELLOW}  ⚠️ {b['error']}{C.RESET}")
        elif not b["breaches"]:
            o.append(f"{C.GREEN}  ✅ Sin brechas registradas{C.RESET}")
        else:
            o.append(f"{C.RED}  {len(b['breaches'])} brechas:{C.RESET}")
            for x in b["breaches"][:15]:
                o.append(f"{C.WHITE}   • {x['name']} ({x['date']}): {C.GRAY}{', '.join(x['data'][:6])}{C.RESET}")
    if d["username_candidates"]:
        o.append(sec("Posibles usernames derivados"))
        o.append(f"{C.WHITE}  {', '.join(d['username_candidates'])}")
    out = "\n".join(o) + C.RESET
    if r.get("pivot"):
        out += render_user(r["pivot"])
    return out


def render_phone(r: Dict[str, Any]) -> str:
    d = r["data"]
    o = [hdr("📱 ANÁLISIS DE TELÉFONO"), kv("Entrada", r["target"]),
         kv("Válido", "✅ sí" if d["valid"] else f"❌ no ({d['possible_reason']})"),
         sec("Formatos"), kv("  E.164", d["e164"]), kv("  Internacional", d["international"]),
         kv("  Nacional", d["national"]), kv("  RFC3966", d["rfc3966"]),
         sec("Numeración"),
         kv("  País", f"{d['country_name'] or d['region']} ({d['region']}, +{d['country_code']})"),
         kv("  Zona geográfica", d["location"] or "N/D"),
         kv("  Tipo de línea", d["line_type"]),
         kv("  Operador (asignación original)", d["carrier"] or "N/D"),
         kv("  Dígitos nacionales", d["digits"]),
         kv("  Marcable internacionalmente", "sí" if d["dialable_internationally"] else "no/N/D"),
         kv("  Portabilidad en la región", "sí" if d["portable_region"] else "no/N/D")]
    if d["timezones"]:
        o.append(sec("Zona horaria"))
        for t in d["timezones"][:4]:
            lt = local_time(t)
            o.append(f"{C.WHITE}  {t}{C.GRAY}{'  → ahora ' + lt if lt else ''}{C.RESET}")
    return "\n".join(o) + C.RESET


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
    o.append(f"{C.WHITE}  TXT   {C.RESET}{C.GRAY}{'—' if not txt else ''}")
    for t in txt[:8]:
        o.append(f"{C.GRAY}        {t[:110]}{C.RESET}")
    o.append(f"{C.WHITE}  DNSSEC: {_yn(d['dnssec'])}{C.RESET}")
    if d["hosting"]:
        o.append(sec("Hosting / red (ASN)"))
        for h in d["hosting"]:
            o.append(f"{C.WHITE}  {h['ip']}  AS{h.get('asn', '?')}  {h.get('org', '')}  {C.GRAY}{h.get('prefix', '')} {h.get('country', '')}{C.RESET}")
    if d["tech"]:
        o.append(sec("Servicios detectados (por DNS: NS, SPF y verificaciones TXT)"))
        o.append(f"{C.WHITE}  {', '.join(d['tech'])}{C.RESET}")
    a, ex = d["email_auth"], d["mail_extras"]
    o.append(sec("Seguridad de correo"))
    o.append(f"{C.WHITE}  SPF {_yn(a['spf'])} {a['spf_policy'] or ''}   DMARC {_yn(a['dmarc'])} {a['dmarc_policy'] or ''}"
             f"   DKIM {_yn(a['dkim_selectors'])}   MTA-STS {_yn(ex['mta_sts'])}   BIMI {_yn(ex['bimi'])}")
    sd = d.get("subdomains")
    if sd is not None:
        o.append(sec("Certificate Transparency (crt.sh)"))
        if sd.get("ok"):
            subs = sd["subdomains"]
            o.append(kv("  Certificados", sd.get("certificates")))
            o.append(kv("  Primer / último certificado", f"{(sd.get('first_cert') or '?')[:10]} / {(sd.get('last_cert') or '?')[:10]}"))
            if sd.get("issuers"):
                o.append(kv("  Emisores", ", ".join(f"{k} ({v})" for k, v in sd["issuers"].items())))
            o.append(kv("  Wildcard", "sí" if sd.get("wildcard") else "no"))
            o.append(kv("  Subdominios", len(subs)))
            o += [f"{C.WHITE}  • {s}" for s in subs[:40]]
            if len(subs) > 40:
                o.append(f"{C.GRAY}  ... y {len(subs) - 40} más (usa --json o -o informe.html para verlos todos){C.RESET}")
        else:
            o.append(f"{C.YELLOW}  ⚠️ {sd.get('note')}{C.RESET}")
    wb = d.get("wayback")
    if wb is not None:
        o.append(sec("Wayback Machine"))
        snap = wb.get("closest")
        o.append(kv("  Primera captura", wb.get("first_capture") or "N/D"))
        o.append(kv("  Captura más cercana", f"{snap['url']} ({snap['timestamp']})" if snap else "ninguna"))
    return "\n".join(o) + C.RESET


def render_ip(r: Dict[str, Any]) -> str:
    d = r["data"]
    o = [hdr("📡 ANÁLISIS DE IP"), kv("IP", r["target"]), kv("Versión", f"IPv{d['version']}"),
         kv("DNS inverso", ", ".join(d["reverse_dns"]) or "—")]
    a = d.get("asn") or {}
    if a:
        o.append(sec("ASN (Team Cymru, DNS)"))
        o += [kv("  ASN", f"AS{a.get('asn')} · {a.get('org', '')}"), kv("  Prefijo", a.get("prefix")),
              kv("  País / RIR", f"{a.get('country')} / {a.get('registry')}")]
    if d["rdap"]:
        o.append(sec("RDAP"))
        for k, lbl in (("name", "Red"), ("handle", "Handle"), ("country", "País"), ("range", "Rango"), ("type", "Tipo")):
            if d["rdap"].get(k):
                o.append(kv(f"  {lbl}", d["rdap"][k]))
    sh = d.get("shodan")
    if sh and sh.get("found"):
        o.append(sec("Shodan (datos ya indexados)"))
        o += [kv("  Org", sh.get("org")), kv("  Puertos", ", ".join(map(str, sh.get("ports", [])))),
              kv("  Productos", ", ".join(sh.get("products", [])) or "—"),
              kv("  Hostnames", ", ".join(sh.get("hostnames", [])) or "—")]
    elif sh and sh.get("error"):
        o.append(f"{C.YELLOW}Shodan: {sh['error']}{C.RESET}")
    return "\n".join(o) + C.RESET


def render_user(r: Dict[str, Any]) -> str:
    if "error" in r:
        return f"\n{C.RED}❌ [{r['engine']}] {r['error']}{C.RESET}"
    o = [hdr(f"👤 USERNAME - {r['engine']}"), kv("Username", r["target"])]
    if "checked" in r:
        o.append(kv("Sitios comprobados", r["checked"]))
        o.append(kv("Resultado", f"{len(r['found'])} fiables, {len(r['possible'])} posibles, "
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
        o.append(sec("⚪ No concluyentes (bloqueo, login o respuesta idéntica para cualquier usuario)"))
        o.append(f"{C.GRAY}  {', '.join(p['name'] for p in r['inconclusive'])}{C.RESET}")
    if not r["found"] and not r.get("possible"):
        o.append(f"\n{C.YELLOW}⚠️ No se encontraron perfiles fiables{C.RESET}")
    if r.get("raw_output"):
        o.append(sec("Salida cruda"))
        o.append(f"{C.GRAY}{r['raw_output']}{C.RESET}")
    o.append(f"\n{C.GRAY}ℹ️ Mismo username ≠ misma persona: verifica a mano antes de atribuir identidad.{C.RESET}")
    return "\n".join(o) + C.RESET


def render_dorks(r: Dict[str, Any]) -> str:
    o = [hdr("🔎 DORKS (se abren manualmente)"), kv("Objetivo", f"{r['target']} ({r['kind']})")]
    for q in r["queries"]:
        o.append(f"{C.WHITE}  {q['q']}{C.RESET}\n{C.GRAY}    {q['url']}{C.RESET}")
    return "\n".join(o)


def render_variants(r: Dict[str, Any]) -> str:
    o = [hdr("🧩 VARIANTES DE USERNAME"), kv("Nombre", r["target"]), kv("Variantes", len(r["variants"]))]
    o += [f"{C.WHITE}  {v}{C.RESET}" for v in r["variants"]]
    o.append(f"\n{C.GRAY}Son hipótesis, no hechos: úsalas con 'user -f' y verifica cada coincidencia.{C.RESET}")
    return "\n".join(o)


# ==========================================================
# INFORMES (HTML / Markdown) - todo el contenido se escapa
# ==========================================================
def _h(x: Any) -> str:
    return html_lib.escape(str(x), quote=True)


def _html_val(v: Any, depth: int = 0) -> str:
    if depth > 8:
        return _h(v)
    if isinstance(v, dict):
        rows = "".join(f"<tr><th>{_h(k)}</th><td>{_html_val(x, depth + 1)}</td></tr>" for k, x in v.items())
        return f"<table>{rows}</table>" if rows else '<span class="mut">—</span>'
    if isinstance(v, (list, tuple)):
        if not v:
            return '<span class="mut">—</span>'
        return "<ul>" + "".join(f"<li>{_html_val(x, depth + 1)}</li>" for x in v) + "</ul>"
    if v is None or v == "":
        return '<span class="mut">—</span>'
    if isinstance(v, bool):
        return "✅" if v else "❌"
    s = str(v)
    if re.match(r"^https?://[^\s<>\"']+$", s, re.I):
        return f'<a href="{_h(s)}" rel="noopener noreferrer nofollow" target="_blank">{_h(s)}</a>'
    return _h(s)


_REPORT_CSS = (
    ":root{color-scheme:dark light;--bg:#0f1420;--card:#171e2e;--fg:#e6e9f0;--mut:#8a94a8;--ac:#ff8a2b;--bd:#262f45}"
    "@media(prefers-color-scheme:light){:root{--bg:#f5f6fa;--card:#fff;--fg:#1c2233;--mut:#667086;--bd:#dfe3ee}}"
    "body{margin:0;padding:24px;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}"
    "h1{color:var(--ac);margin:0 0 4px}.sub{color:var(--mut);margin-bottom:24px}"
    ".card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;margin:0 0 20px;"
    "overflow-x:auto}h2{margin:0 0 12px;font-size:18px}table{border-collapse:collapse;width:100%}"
    "th{text-align:left;vertical-align:top;color:var(--mut);padding:4px 12px 4px 0;width:1%;white-space:nowrap}"
    "td{padding:4px 0;word-break:break-word}ul{margin:0;padding-left:18px}.mut{color:var(--mut)}"
    "a{color:var(--ac)}.obs{list-style:none;padding:0}.obs li{padding:6px 10px;margin:4px 0;border-radius:8px;"
    "background:rgba(128,128,128,.12)}footer{color:var(--mut);font-size:12px;margin-top:24px}"
)


def build_html(results: List[Dict[str, Any]]) -> str:
    cards = []
    for r in results:
        title = f"{str(r.get('type', '?')).upper()} · {r.get('target', '')}"
        items = r.get("observations") or []
        obs_html = ""
        if items:
            lis = "".join(f"<li>{ICON.get(x.get('level'), '•')} {_h(x.get('text'))}</li>" for x in items)
            obs_html = f'<h3>Observaciones</h3><ul class="obs">{lis}</ul>'
        body = _html_val({k: v for k, v in r.items() if k not in ("observations", "type")})
        cards.append(f'<section class="card"><h2>{_h(title)}</h2>{obs_html}{body}</section>')
    return ("<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\">"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            "<meta name=\"referrer\" content=\"no-referrer\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>LYRA PRO - Informe</title><style>{_REPORT_CSS}</style></head><body>"
            f"<h1>LYRA PRO</h1><div class=\"sub\">Informe OSINT pasivo · {_h(now())} · v{_h(__version__)}</div>"
            + "".join(cards) +
            "<footer>Solo fuentes públicas. Mismo dato ≠ misma persona: verificar antes de atribuir. "
            "Uso legal y ético.</footer></body></html>")


def build_md(results: List[Dict[str, Any]]) -> str:
    out = [f"# LYRA PRO - Informe\n\n_{now()} · v{__version__}_\n"]
    for r in results:
        out.append(f"\n## {str(r.get('type', '?')).upper()} · {r.get('target', '')}\n")
        for x in r.get("observations") or []:
            out.append(f"- {ICON.get(x.get('level'), '•')} {x.get('text')}")
        out.append("\n```json\n" + json.dumps({k: v for k, v in r.items() if k != "observations"},
                                              ensure_ascii=False, indent=2, default=str) + "\n```\n")
    return "\n".join(out)


# ==========================================================
# DOCTOR / HISTORIAL
# ==========================================================
def doctor() -> int:
    print(hdr("🩺 DIAGNÓSTICO"))
    problems = 0

    def line(ok: Optional[bool], text: str) -> None:
        nonlocal problems
        mark = {True: f"{C.GREEN}✅", False: f"{C.RED}❌", None: f"{C.YELLOW}➖"}[ok]
        problems += ok is False
        print(f"  {mark}{C.RESET} {text}")

    line(sys.version_info >= (3, 8), f"Python {sys.version.split()[0]} (se requiere ≥ 3.8)")
    line(True, f"requests {requests.__version__}")
    line(HAS_DNS, "dnspython" + ("" if HAS_DNS else "  → pip install dnspython"))
    line(HAS_PHONE, "phonenumbers" + ("" if HAS_PHONE else "  → pip install phonenumbers"))
    line(True if tracker.maigret else None, f"Maigret: {'instalado' if tracker.maigret else 'no instalado (opcional)'}")
    line(True if tracker.sherlock else None, f"Sherlock: {'instalado' if tracker.sherlock else 'no instalado (opcional)'}")
    for var, what in (("HIBP_API_KEY", "brechas de email"), ("SHODAN_API_KEY", "datos de IP indexados")):
        line(True if os.environ.get(var) else None, f"{var}: {'definida' if os.environ.get(var) else 'sin definir'} ({what}, opcional)")
    print(f"\n{C.CYAN}  Conectividad:{C.RESET}")
    t0 = time.time()
    line(bool(dns_query("example.com", "A")) if HAS_DNS else None, f"DNS ({time.time() - t0:.1f}s)")
    for name, url in (("RDAP (rdap.org)", "https://rdap.org/domain/example.com"),
                      ("crt.sh", "https://crt.sh/?q=lyra-doctor.invalid&output=json"),
                      ("Wayback", "https://archive.org/wayback/available?url=example.com"),
                      ("Gravatar", "https://en.gravatar.com/0.json"),
                      ("GitHub API", "https://api.github.com/rate_limit"),
                      ("keys.openpgp.org", "https://keys.openpgp.org/"),
                      ("Tor exit list", "https://check.torproject.org/torbulkexitlist")):
        t0 = time.time()
        r = http_get(url, timeout=(5, 12), max_bytes=2000)
        line(r.status != 0, f"{name} ({time.time() - t0:.1f}s){'' if r.status else '  → ' + r.error}")
    print(f"\n  Datos locales: {HOME}")
    return 1 if problems else 0


def show_history(n: int = 30, clear: bool = False) -> None:
    if clear:
        try:
            AUDIT_LOG.unlink()
        except FileNotFoundError:
            pass
        print("Historial borrado")
        return
    if not AUDIT_LOG.exists():
        print("Sin historial")
        return
    lines = AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
    print(hdr("🕘 HISTORIAL DE CONSULTAS"))
    for ln in lines:
        print(f"{C.GRAY}  {ln.replace(chr(9), '  |  ')}{C.RESET}")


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
        elif kind == "domain":
            print(f"{C.GRAY}(Interpretado como dominio. Si es un username usa 'user' o '@{target}'){C.RESET}",
                  file=sys.stderr)
    if not getattr(a, "no_log", False):
        audit(kind, target)
    if kind == "dorks":
        return [make_dorks(target)]
    if kind == "variants":
        return [{"type": "variants", "target": target, "variants": name_variants(target)}]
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
    res = ANALYZERS[kind].analyze(target, region=getattr(a, "region", None), fast=getattr(a, "fast", False),
                                  breaches=getattr(a, "breaches", False))
    if kind == "email" and getattr(a, "pivot", False) and "error" not in res:
        cands = res["data"]["username_candidates"]
        if cands:
            res["pivot"] = tracker.track_lyra(cands[0], threads=getattr(a, "threads", 20))
    return [res]


def emit(results: List[Dict[str, Any]], a: argparse.Namespace) -> None:
    as_json = getattr(a, "json", False)
    if as_json:
        text = json.dumps(results if len(results) > 1 else results[0], ensure_ascii=False, indent=2, default=str)
    elif getattr(a, "plain", False) and results and results[0].get("type") == "variants":
        text = "\n".join(results[0]["variants"])
    else:
        text = "\n".join(render(r) for r in results)
    print(text)
    out = getattr(a, "output", None)
    if not out:
        return
    suffix = Path(out).suffix.lower()
    try:
        if as_json:
            content = text
        elif suffix in (".html", ".htm"):
            content = build_html(results)
        elif suffix == ".md":
            content = build_md(results)
        else:
            content = ANSI_RE.sub("", text)
        Path(out).write_text(content + "\n", encoding="utf-8")
        print(f"{C.GREEN}💾 Guardado en {out}{C.RESET}", file=sys.stderr)
    except OSError as e:
        print(f"{C.RED}No se pudo guardar: {e}{C.RESET}", file=sys.stderr)


# ==========================================================
# MENÚ INTERACTIVO
# ==========================================================
def default_args(**kw: Any) -> argparse.Namespace:
    base = dict(json=False, output=None, no_log=False, engine="lyra", category=None, threads=20,
                top_sites=500, tool_timeout=900, region=None, fast=False, pivot=False, breaches=False, plain=False)
    base.update(kw)
    return argparse.Namespace(**base)


def banner() -> None:
    mg = "✅" if tracker.maigret else "❌"
    sh = "✅" if tracker.sherlock else "❌"
    hb = "✅" if os.environ.get("HIBP_API_KEY") else "➖"
    sd = "✅" if os.environ.get("SHODAN_API_KEY") else "➖"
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
      {mg} Maigret   {sh} Sherlock   {hb} HIBP   {sd} Shodan{C.RESET}
{C.GRAY}      Sin login · sin mensajes · sin sondeo SMTP · informes HTML/MD{C.RESET}""")


def interactive() -> None:
    items = [("1", "📱 Teléfono", "phone"), ("2", "📧 Email", "email"),
             ("3", "📧 Email + brechas (HIBP, solo tu email o con permiso)", "email_b"),
             ("4", "🌐 Dominio", "domain"), ("5", "📡 IP", "ip"),
             ("6", "👤 Username (LYRA)", "user_lyra"), ("7", "⚡ Username (Maigret)", "user_maigret"),
             ("8", "⚡ Username (Sherlock)", "user_sherlock"), ("9", "🧩 Variantes de un nombre", "variants"),
             ("10", "🤖 Automático", "auto"), ("11", "🔎 Dorks", "dorks"), ("12", "🩺 Diagnóstico", "doctor"),
             ("13", "🕘 Historial", "history"), ("14", "🔧 Instalar Maigret/Sherlock", "install"),
             ("15", "🧹 Limpiar caché", "cache"), ("0", "🚪 Salir", "exit")]
    while True:
        os.system("cls" if os.name == "nt" else "clear")
        banner()
        print(f"\n{C.CYAN}{C.BOLD}  MENÚ{C.RESET}")
        for k, label, _ in items:
            print(f"  {C.ORANGE}[{k:>2}]{C.RESET} {label}")
        choice = input(f"\n{C.ORANGE}Elige: {C.RESET}").strip()
        action = next((x[2] for x in items if x[0] == choice), None)
        if action is None:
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
            elif action == "doctor":
                doctor()
            elif action == "history":
                show_history()
            else:
                target = input(f"{C.WHITE}Objetivo: {C.RESET}").strip()
                if target:
                    a = default_args()
                    kind = action
                    if action == "email_b":
                        kind, a.breaches = "email", True
                    elif action.startswith("user_"):
                        kind, a.engine = "username", action.split("_")[1]
                    elif action == "phone" and not target.startswith("+"):
                        a.region = input("Región (ej. ES) o vacío: ").strip() or None
                    out = input("Guardar informe (ej. informe.html / .md / .json) o Enter: ").strip()
                    a.output = out or None
                    a.json = bool(out) and out.lower().endswith(".json")
                    print(f"\n{C.GRAY}Analizando...{C.RESET}")
                    emit(execute(kind, target, a), a)
        except KeyboardInterrupt:
            print(f"\n{C.YELLOW}Cancelado{C.RESET}")
        input(f"\n{C.GRAY}Enter para continuar...{C.RESET}")


# ==========================================================
# CLI
# ==========================================================
def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="salida en JSON")
    common.add_argument("-o", "--output", help="guardar (.html, .md, .json o texto según extensión)")
    common.add_argument("-f", "--file", help="archivo con un objetivo por línea")
    common.add_argument("--no-color", action="store_true")
    common.add_argument("--no-log", action="store_true", help="no registrar en audit.log")

    p = argparse.ArgumentParser(prog="lyra_pro", description="LYRA PRO - OSINT pasivo y ético")
    sub = p.add_subparsers(dest="cmd")
    for name, helptxt in (("email", "analizar email"), ("phone", "analizar teléfono"),
                          ("domain", "analizar dominio"), ("ip", "analizar IP"),
                          ("user", "buscar username"), ("auto", "detectar tipo automáticamente"),
                          ("dorks", "generar dorks de búsqueda"), ("variants", "variantes de username desde un nombre")):
        sp = sub.add_parser(name, parents=[common], help=helptxt)
        sp.add_argument("target", nargs="?")
        if name in ("phone", "auto"):
            sp.add_argument("--region", help="región por defecto si no hay prefijo (ej. ES)")
        if name in ("domain", "auto"):
            sp.add_argument("--fast", action="store_true", help="omitir crt.sh y Wayback")
        if name in ("email", "auto"):
            sp.add_argument("--pivot", action="store_true", help="buscar el username derivado del email")
            sp.add_argument("--breaches", action="store_true",
                            help="consultar HIBP (requiere HIBP_API_KEY; solo tu email o con autorización)")
        if name in ("user", "auto", "email"):
            sp.add_argument("--threads", type=int, default=20)
        if name in ("user", "auto"):
            sp.add_argument("--engine", choices=["lyra", "maigret", "sherlock", "all"], default="lyra")
            sp.add_argument("--category", choices=CATEGORIES, help="limitar motor LYRA a una categoría")
            sp.add_argument("--top-sites", type=int, default=500, help="Maigret: nº de sitios top")
            sp.add_argument("--tool-timeout", type=int, default=900)
        if name == "variants":
            sp.add_argument("--plain", action="store_true", help="solo la lista, una por línea (para 'user -f')")
    ins = sub.add_parser("install", help="instalar Maigret/Sherlock en un venv aislado")
    ins.add_argument("which", nargs="?", choices=["maigret", "sherlock", "all"], default="all")
    ca = sub.add_parser("cache", help="gestionar caché")
    ca.add_argument("action", choices=["clear"])
    hi = sub.add_parser("history", help="ver el registro local de consultas")
    hi.add_argument("-n", type=int, default=30)
    hi.add_argument("--clear", action="store_true")
    hi.add_argument("--no-color", action="store_true")
    sub.add_parser("doctor", help="diagnóstico de dependencias y conectividad").add_argument("--no-color", action="store_true")
    sub.add_parser("menu", help="menú interactivo").add_argument("--no-color", action="store_true")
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
        if args.cmd == "doctor":
            return doctor()
        if args.cmd == "history":
            show_history(args.n, args.clear)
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
    except BrokenPipeError:
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    sys.exit(main())
