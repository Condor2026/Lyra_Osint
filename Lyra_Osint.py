
#!/usr/bin/env python3
# ==========================================================
# LYRA PRO v3.4 - OSINT PASIVO DE FUENTES PÚBLICAS
# By:Condor2026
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
#   python lyra_pro.py correlate a@b.com @alias dominio.com --purpose own -o grafo.html
#   python lyra_pro.py exposure --email a@b.com --user alias --domain mio.com --purpose own
#   python lyra_pro.py case new NOMBRE --purpose authorized | add | verify | graph | report | purge
#   python lyra_pro.py watch NOMBRE [--every 60]
#   python lyra_pro.py headers correo.eml [--enrich]     (analiza cabeceras; '-' = stdin)
#   python lyra_pro.py scan https://sitio.tld/x | 8.8.8.8 | dominio.tld | <hash> | archivo.bin
#        [--local-only] [--keyless] [--strip-query] [--submit --yes]   (VirusTotal y más fuentes)
#   python lyra_pro.py install [maigret|sherlock|all]
#   python lyra_pro.py cache clear
# Opciones comunes: --json  -o informe.html|.md|.json|.txt  -f LISTA.txt  --no-color  --no-log
# Claves opcionales (variables de entorno, nunca por argumento): HIBP_API_KEY, SHODAN_API_KEY,
#   VT_API_KEY, GSB_API_KEY, ABUSEIPDB_API_KEY, ABUSECH_API_KEY, OTX_API_KEY, GREYNOISE_API_KEY
# ==========================================================
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import hashlib
import heapq
import html as html_lib
import ipaddress
import json
import math
import os
import random
import re
import secrets
import shutil
import sqlite3
import stat
import string
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import venv
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email import header as email_header
from email import parser as email_parser
from email import utils as email_utils
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse, urlunparse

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

__version__ = "3.4"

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
    r = sanitize_obj(r)  # datos no confiables (DNS, emails, APIs): fuera secuencias de control/ANSI
    if "error" in r:
        return f"\n{C.RED}❌ [{r.get('target', '')}] {r['error']}{C.RESET}"
    fn = {"email": render_email, "phone": render_phone, "domain": render_domain, "ip": render_ip,
          "username": render_user, "dorks": render_dorks, "variants": render_variants,
          "graph": render_graph, "exposure": render_exposure, "headers": render_headers, "threat": render_threat}.get(str(r.get("type")))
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
    for var, what in (("HIBP_API_KEY", "brechas de email"), ("SHODAN_API_KEY", "datos de IP indexados"),
                      ("VT_API_KEY", "VirusTotal"), ("GSB_API_KEY", "Google Safe Browsing"), ("ABUSEIPDB_API_KEY", "AbuseIPDB"),
                      ("ABUSECH_API_KEY", "URLhaus/ThreatFox/MalwareBazaar"), ("OTX_API_KEY", "AlienVault OTX"),
                      ("GREYNOISE_API_KEY", "GreyNoise")):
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
                      ("Tor exit list", "https://check.torproject.org/torbulkexitlist"),
                      ("Shodan InternetDB", "https://internetdb.shodan.io/8.8.8.8"),
                      ("CIRCL hashlookup", "https://hashlookup.circl.lu/info"),
                      ("OpenPhish feed", "https://openphish.com/feed.txt")):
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
    if kind == "threat":
        k, ind = threat_kind(target)
        if not getattr(a, "no_log", False):
            audit(f"scan:{k or '?'}", (urlparse(ind).hostname or "") if k == "url" else (os.path.basename(ind) if k == "file" else ind))
        return [run_threat(target, opts_from_args(a))]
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
    if getattr(a, "redact", False):
        results = [redact_ips(redact_obj(r)) if r.get("type") == "headers" else
                   redact_urls(redact_obj(r)) if r.get("type") == "threat" else redact_obj(r) for r in results]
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
# ÉTICA INTEGRADA: finalidad declarada, minimización, redacción
# ==========================================================
PURPOSES = {
    "own": "Investigo MIS PROPIOS datos o los de mi organización",
    "authorized": "Tengo AUTORIZACIÓN del titular de los datos",
    "research": "Investigación periodística o de seguridad documentada y proporcionada",
}
EMAIL_ANY = re.compile(r"[A-Za-z0-9._%+'\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PHONE_ANY = re.compile(r"\+\d[\d\s().\-]{6,}\d")


def require_purpose(args: argparse.Namespace, allowed: Optional[List[str]] = None) -> Optional[str]:
    """Obliga a declarar la finalidad antes de correlacionar datos de personas. Se guarda en el historial."""
    allowed = allowed or list(PURPOSES)
    p = getattr(args, "purpose", None)
    if p not in allowed:
        if p:
            print(f"{C.RED}Para este comando la finalidad debe ser: {', '.join(allowed)}{C.RESET}", file=sys.stderr)
            return None
        if not sys.stdin.isatty():
            print(f"{C.RED}Indica la finalidad con --purpose {'|'.join(allowed)}{C.RESET}", file=sys.stderr)
            return None
        print(f"\n{C.CYAN}{C.BOLD}Declara la finalidad de esta investigación:{C.RESET}")
        opts = [k for k in PURPOSES if k in allowed]
        for i, k in enumerate(opts, 1):
            print(f"  {C.ORANGE}[{i}]{C.RESET} {PURPOSES[k]}")
        ch = input(f"{C.ORANGE}Elige (Enter cancela): {C.RESET}").strip()
        if not ch.isdigit() or not 1 <= int(ch) <= len(opts):
            return None
        p = opts[int(ch) - 1]
    if not getattr(args, "no_log", False):
        audit(f"purpose:{p}", getattr(args, "case_name", "") or "sesión")
    return p


def redact_text(s: str) -> str:
    def m_email(m: "re.Match[str]") -> str:
        local, dom = m.group(0).split("@", 1)
        parts = dom.split(".")
        return f"{local[:1]}***@{parts[0][:1]}***.{parts[-1]}"

    def m_phone(m: "re.Match[str]") -> str:
        d = re.sub(r"\D", "", m.group(0))
        return f"+{d[:2]}{'*' * max(0, len(d) - 4)}{d[-2:]}"

    return PHONE_ANY.sub(m_phone, EMAIL_ANY.sub(m_email, s))


def redact_obj(o: Any) -> Any:
    if isinstance(o, str):
        return redact_text(o)
    if isinstance(o, dict):
        return {k: redact_obj(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [redact_obj(v) for v in o]
    return o


def mask_handle(s: str) -> str:
    if len(s) <= 3:
        return s[:1] + "**"
    return s[:2] + "*" * min(6, len(s) - 2)


# ==========================================================
# GRAFO DE CORRELACIÓN CON NIVEL DE CONFIANZA
# ==========================================================
def norm_url(u: str) -> str:
    u = re.sub(r"^https?://(www\.)?", "", (u or "").strip().lower())
    u = u.split("?")[0].split("#")[0].rstrip("/")
    return "x.com/" + u[len("twitter.com/"):] if u.startswith("twitter.com/") else u


def conf_label(c: float) -> str:
    return "alta" if c >= 0.85 else "media" if c >= 0.6 else "baja" if c >= 0.3 else "muy baja (hipótesis)"


def conf_color(c: float) -> str:
    return C.GREEN if c >= 0.85 else C.CYAN if c >= 0.6 else C.YELLOW if c >= 0.3 else C.GRAY


class Graph:
    """Nodos + vínculos dirigidos (descubierto desde → descubierto). Cada vínculo acumula evidencias independientes
    que se combinan con 'noisy-OR': conf = 1 - Π(1 - conf_i)."""

    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def node(self, kind: str, label: str, key: Optional[str] = None, url: Optional[str] = None) -> str:
        nid = f"{kind}:{(key or label).lower()}"
        if nid not in self.nodes:
            self.nodes[nid] = {"id": nid, "type": kind, "label": label, "url": url}
        elif url and not self.nodes[nid].get("url"):
            self.nodes[nid]["url"] = url
        return nid

    def edge(self, s: str, t: str, text: str, conf: float) -> None:
        if s == t:
            return
        e = self.edges.setdefault((s, t), {"source": s, "target": t, "evidence": [], "conf": 0.0})
        if not any(x["text"] == text for x in e["evidence"]):
            e["evidence"].append({"text": text, "conf": conf})
        p = 1.0
        for x in e["evidence"]:
            p *= 1 - x["conf"]
        e["conf"] = round(1 - p, 4)


def _g_email(g: Graph, r: Dict[str, Any]) -> str:
    d, addr = r["data"], r["target"]
    e = g.node("email", addr)
    g.edge(e, g.node("domain", d["domain"]), "Dominio del email (estructura)", 1.0)
    grav = d["gravatar"]
    if grav.get("found"):
        gv = g.node("profile", f"Gravatar{' · ' + grav['display_name'] if grav.get('display_name') else ''}",
                    key=f"gravatar:{addr}")
        g.edge(e, gv, "Perfil Gravatar asociado al hash de este email", 0.95)
        for acc in grav.get("accounts", []):
            if acc.get("url"):
                p = g.node("profile", str(acc.get("name") or "perfil").capitalize(), key=norm_url(acc["url"]), url=acc["url"])
                g.edge(gv, p, "Cuenta enlazada por el propio titular en su Gravatar", 0.85)
    for u in d["github"].get("users", []):
        p = g.node("profile", "GitHub", key=norm_url(u["url"]), url=u["url"])
        g.edge(e, p, "Email público en el perfil de GitHub", 0.95)
        g.edge(e, g.node("username", u["login"]), "Login de GitHub vinculado a este email", 0.95)
    if d["pgp"].get("found"):
        g.edge(e, g.node("other", "Clave PGP", key=f"pgp:{addr}"), "Clave PGP verificada para este email", 0.95)
    for c in d["username_candidates"]:
        g.edge(e, g.node("username", c), "Derivado de la parte local del email (hipótesis)", 0.30)
    for b in (d.get("breaches") or {}).get("breaches", []) or []:
        g.edge(e, g.node("other", f"Brecha: {b['name']}", key=f"breach:{b['name']}"),
               "Aparece en una brecha conocida (HIBP)", 1.0)
    if r.get("pivot"):
        _g_user(g, r["pivot"])
    return e


def _g_user(g: Graph, r: Dict[str, Any]) -> Optional[str]:
    if "error" in r:
        return None
    u = g.node("username", r["target"])
    for lst, conf, txt in (("found", 0.50, "Mismo username en {s} (puede ser un homónimo)"),
                           ("possible", 0.20, "Posible mismo username en {s} (sin confirmar)")):
        for p in r.get(lst) or []:
            n = g.node("profile", p["name"], key=norm_url(p["url"]), url=p["url"])
            g.edge(u, n, txt.format(s=p["name"]), conf)
    return u


def _g_domain(g: Graph, r: Dict[str, Any]) -> str:
    d, dom = r["data"], g.node("domain", r["target"])
    for h in d.get("hosting", []):
        ip = g.node("ip", h["ip"])
        g.edge(dom, ip, "Registro DNS A/AAAA", 1.0)
        if h.get("asn"):
            g.edge(ip, g.node("asn", f"AS{h['asn']} {h.get('org', '')}".strip(), key=f"as{h['asn']}"),
                   "Anuncio BGP (Team Cymru)", 1.0)
    for s in d.get("tech", []):
        g.edge(dom, g.node("service", s), "Huella DNS (NS/SPF/TXT)", 0.90)
    reg = d["rdap"].get("registrar")
    if reg:
        g.edge(dom, g.node("other", reg, key=f"registrar:{reg}"), "Registrador según RDAP", 1.0)
    for sd in ((d.get("subdomains") or {}).get("subdomains") or [])[:25]:
        if sd != r["target"]:
            g.edge(dom, g.node("domain", sd), "Visto en un certificado público (CT)", 0.95)
    return dom


def _g_ip(g: Graph, r: Dict[str, Any]) -> str:
    d, ip = r["data"], g.node("ip", r["target"])
    a = d.get("asn") or {}
    if a.get("asn"):
        g.edge(ip, g.node("asn", f"AS{a['asn']} {a.get('org', '')}".strip(), key=f"as{a['asn']}"),
               "Anuncio BGP (Team Cymru)", 1.0)
    for h in d.get("reverse_dns", []):
        g.edge(ip, g.node("domain", h), "DNS inverso (PTR)", 0.9)
    return ip


def _g_phone(g: Graph, r: Dict[str, Any]) -> str:
    d, ph = r["data"], g.node("phone", r["data"]["e164"])
    g.edge(ph, g.node("other", d.get("country_name") or d["region"], key=f"country:{d['region']}"),
           "Prefijo internacional", 1.0)
    return ph


def build_graph(results: List[Dict[str, Any]]) -> Tuple[Graph, List[str]]:
    g, seeds = Graph(), []
    fn = {"email": _g_email, "username": _g_user, "domain": _g_domain, "ip": _g_ip, "phone": _g_phone}
    for r in results:
        if "error" in r or r.get("type") not in fn:
            continue
        s = fn[r["type"]](g, r)
        if s and s not in seeds:
            seeds.append(s)
    return g, seeds


def compute_conf(g: Graph, seeds: List[str]) -> Dict[str, float]:
    conf = {n: 0.0 for n in g.nodes}
    for s in seeds:
        conf[s] = 1.0
    inc: Dict[str, List[Tuple[str, float]]] = {}
    for (s, t), e in g.edges.items():
        inc.setdefault(t, []).append((s, e["conf"]))
    for _ in range(len(g.nodes) + 2):
        changed = False
        for n in g.nodes:
            if n in seeds:
                continue
            p = 1.0
            for s, c in inc.get(n, []):
                p *= 1 - conf[s] * c
            v = min(1.0, 1 - p)
            if abs(v - conf[n]) > 1e-9:
                conf[n], changed = v, True
        if not changed:
            break
    return conf


def best_path(g: Graph, a: str, b: str) -> Optional[Tuple[float, List[str]]]:
    adj: Dict[str, List[Tuple[str, float]]] = {}
    for (s, t), e in g.edges.items():
        if e["conf"] > 0:
            w = -math.log(min(e["conf"], 0.999999))
            adj.setdefault(s, []).append((t, w))
            adj.setdefault(t, []).append((s, w))
    dist, prev, heap = {a: 0.0}, {}, [(0.0, a)]
    while heap:
        d, n = heapq.heappop(heap)
        if n == b:
            break
        if d > dist.get(n, math.inf):
            continue
        for m, w in adj.get(n, []):
            if d + w < dist.get(m, math.inf):
                dist[m], prev[m] = d + w, n
                heapq.heappush(heap, (d + w, m))
    if b not in dist:
        return None
    path = [b]
    while path[-1] != a:
        path.append(prev[path[-1]])
    return math.exp(-dist[b]), path[::-1]


def correlate(results: List[Dict[str, Any]], redact: bool = False) -> Dict[str, Any]:
    g, seeds = build_graph(results)
    if not seeds:
        return {"type": "graph", "target": "(sin semillas)", "error": "No hay resultados válidos que correlacionar"}
    conf = compute_conf(g, seeds)
    nodes = [{**n, "conf": round(conf[n["id"]], 3), "seed": n["id"] in seeds} for n in g.nodes.values()]
    edges = [dict(e) for e in g.edges.values()]
    links = []
    for i, a in enumerate(seeds):
        for b in seeds[i + 1:]:
            bp = best_path(g, a, b)
            links.append({"a": a, "b": b, "conf": round(bp[0], 3) if bp else 0.0, "path": bp[1] if bp else []})
    labels = {n["id"]: n["label"] for n in nodes}
    res: Dict[str, Any] = {"type": "graph", "target": ", ".join(labels[s] for s in seeds), "timestamp": now(),
                           "seeds": seeds, "nodes": nodes, "edges": edges, "seed_links": links}
    res["observations"] = graph_observations(res, labels)
    return redact_graph(res) if redact else res


def graph_observations(res: Dict[str, Any], labels: Dict[str, str]) -> List[Dict[str, str]]:
    o: List[Dict[str, str]] = []
    for l in res["seed_links"]:
        a, b, c = labels[l["a"]], labels[l["b"]], l["conf"]
        if c > 0:
            o.append(obs("ok" if c >= 0.6 else "warn",
                         f"'{a}' y '{b}' parecen relacionados: confianza {round(c * 100)}% ({conf_label(c)})"))
        else:
            o.append(obs("info", f"No se encontró ningún vínculo entre '{a}' y '{b}'"))
    strong = sum(1 for n in res["nodes"] if n["type"] == "profile" and n["conf"] >= 0.6 and not n["seed"])
    o.append(obs("info", f"{strong} perfiles con confianza ≥ 60% · {len(res['nodes'])} nodos · {len(res['edges'])} vínculos"))
    o.append(obs("warn", "La confianza es una estimación heurística (no una probabilidad estadística): "
                         "mismo username ≠ misma persona. Verifica a mano antes de atribuir identidad."))
    return o


def redact_graph(res: Dict[str, Any]) -> Dict[str, Any]:
    """Anonimiza ids y enmascara emails, teléfonos, usernames y URLs de perfil."""
    ids = {n["id"]: f"n{i}" for i, n in enumerate(res["nodes"])}
    nodes = []
    for n in res["nodes"]:
        label, url = redact_text(n["label"]), n.get("url")
        if n["type"] == "username":
            label = mask_handle(label)
        elif n["type"] == "profile" and " · " in label:
            label = label.split(" · ")[0]  # quita nombres propios (p. ej. el del Gravatar)
        if url:
            url = re.sub(r"[^/]+/?$", lambda m: mask_handle(m.group(0).rstrip("/")), url) if n["type"] == "profile" else url
        nodes.append({**n, "id": ids[n["id"]], "label": label, "url": redact_text(url) if url else None})
    edges = [{**e, "source": ids[e["source"]], "target": ids[e["target"]]} for e in res["edges"]]
    links = [{**l, "a": ids[l["a"]], "b": ids[l["b"]], "path": [ids[p] for p in l["path"]]} for l in res["seed_links"]]
    labels = {n["id"]: n["label"] for n in nodes}
    out = {**res, "nodes": nodes, "edges": edges, "seed_links": links, "seeds": [ids[s] for s in res["seeds"]],
           "target": ", ".join(labels[ids[s]] for s in res["seeds"] if ids[s] in labels)}
    out["observations"] = graph_observations(out, labels)
    return out


def render_graph(r: Dict[str, Any]) -> str:
    nodes = {n["id"]: n for n in r["nodes"]}
    adj: Dict[str, List[Dict[str, Any]]] = {}
    for e in r["edges"]:
        adj.setdefault(e["source"], []).append(e)
    o = [hdr("🕸️  GRAFO DE CORRELACIÓN"), kv("Semillas", r["target"]),
         kv("Nodos / vínculos", f"{len(nodes)} / {len(r['edges'])}")]
    if r["seed_links"]:
        o.append(sec("¿Se relacionan las semillas?"))
        for l in r["seed_links"]:
            a, b, c = nodes[l["a"]]["label"], nodes[l["b"]]["label"], l["conf"]
            o.append(f"{C.WHITE}  {a}  ↔  {b}   {conf_color(c)}{round(c * 100)}% {conf_label(c) if c else 'sin vínculo'}{C.RESET}")
    o.append(sec("Árbol de hallazgos (confianza estimada)"))
    seen: set = set()

    def walk(nid: str, depth: int, via: Optional[Dict[str, Any]]) -> None:
        if nid in seen or len(seen) > 220:
            return
        seen.add(nid)
        n = nodes[nid]
        pad = "  " + "│  " * max(0, depth - 1) + ("├─ " if depth else "")
        c = n["conf"]
        o.append(f"{pad}{conf_color(c)}{round(c * 100):>3}%{C.RESET} {C.WHITE}{n['label']}{C.RESET} {C.GRAY}[{n['type']}]{C.RESET}")
        if via and via["evidence"]:
            top = max(via["evidence"], key=lambda x: x["conf"])
            o.append(f"{'  ' + '│  ' * max(0, depth - 1) + '│  '}{C.GRAY}↳ {top['text']}{C.RESET}")
        kids = sorted(adj.get(nid, []), key=lambda e: -nodes[e["target"]]["conf"])
        for e in kids[:30]:
            walk(e["target"], depth + 1, e)
        if len(kids) > 30:
            o.append(f"{pad}{C.GRAY}... +{len(kids) - 30} más{C.RESET}")

    for s in r["seeds"]:
        walk(s, 0, None)
    return "\n".join(o) + C.RESET


_GRAPH_CSS = (
    ":root{color-scheme:dark light;--bg:#0f1420;--card:#171e2e;--fg:#e6e9f0;--mut:#8a94a8;--ac:#ff8a2b;--bd:#262f45}"
    "@media(prefers-color-scheme:light){:root{--bg:#f5f6fa;--card:#fff;--fg:#1c2233;--mut:#667086;--bd:#dfe3ee}}"
    "body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif}"
    "header{padding:14px 20px;border-bottom:1px solid var(--bd)}h1{margin:0;font-size:18px;color:var(--ac)}"
    ".sub,.mut{color:var(--mut)}main{display:grid;grid-template-columns:1fr 340px;gap:0}"
    "svg{width:100%;height:calc(100vh - 150px);min-height:420px;background:var(--bg);touch-action:none}"
    "aside{border-left:1px solid var(--bd);padding:14px 16px;overflow:auto;max-height:calc(100vh - 150px);background:var(--card)}"
    "aside h3{margin:0 0 4px}aside h4{margin:14px 0 4px}.conf{font-weight:600}.ev{padding:6px 8px;margin:6px 0;"
    "border:1px solid var(--bd);border-radius:8px;word-break:break-word}a{color:var(--ac)}"
    ".bar{padding:8px 20px;display:flex;gap:18px;flex-wrap:wrap;align-items:center;border-bottom:1px solid var(--bd)}"
    ".dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:4px}"
    ".obs{padding:8px 20px;margin:0;list-style:none;border-bottom:1px solid var(--bd)}.obs li{padding:2px 0}"
    "@media(max-width:800px){main{grid-template-columns:1fr}aside{border-left:0;max-height:none}}"
)
_GRAPH_JS = r'''
(function(){
"use strict";
var D=JSON.parse(document.getElementById('data').textContent);
var NS='http://www.w3.org/2000/svg',svg=document.getElementById('g');
var COL={email:'#4aa3ff',username:'#ff8a2b',profile:'#2ecc71',domain:'#b266ff',ip:'#ff5c8a',asn:'#8a94a8',service:'#f1c40f',phone:'#1abc9c',other:'#9aa4b5'};
var W=900,H=600,drag=null,alpha=1,minc=0,running=false;
function measure(){var r=svg.getBoundingClientRect();W=r.width||900;H=r.height||600;}
measure();
var nodes=D.nodes.map(function(n,i){var a=i*2.399963,rad=40+14*Math.sqrt(i);
  return Object.assign({},n,{x:W/2+Math.cos(a)*rad,y:H/2+Math.sin(a)*rad,vx:0,vy:0,fixed:false});});
var byId={};nodes.forEach(function(n){byId[n.id]=n;});
var links=D.edges.map(function(e){return Object.assign({},e,{s:byId[e.source],t:byId[e.target]});}).filter(function(l){return l.s&&l.t;});
function el(tag,attrs,parent){var e=document.createElementNS(NS,tag);for(var k in attrs){e.setAttribute(k,attrs[k]);}if(parent){parent.appendChild(e);}return e;}
var gl=el('g',{},svg),gn=el('g',{},svg);
links.forEach(function(l){l.el=el('line',{stroke:'#8a94a8','stroke-linecap':'round'},gl);});
nodes.forEach(function(n){
  var g=el('g',{style:'cursor:pointer'},gn);n.r=n.seed?13:9;
  n.c=el('circle',{r:n.r,fill:COL[n.type]||COL.other,stroke:n.seed?'#ffffff':'none','stroke-width':2},g);
  n.t=el('text',{'font-size':'11',fill:'currentColor',dy:n.r+12,'text-anchor':'middle'},g);
  n.t.textContent=n.label.length>26?n.label.slice(0,25)+'\u2026':n.label;n.g=g;
  g.addEventListener('click',function(ev){ev.stopPropagation();select(n);});
  g.addEventListener('pointerdown',function(ev){drag=n;n.fixed=true;alpha=Math.max(alpha,0.4);kick();ev.preventDefault();});
});
svg.addEventListener('pointermove',function(ev){if(!drag){return;}var r=svg.getBoundingClientRect();drag.x=ev.clientX-r.left;drag.y=ev.clientY-r.top;alpha=Math.max(alpha,0.3);kick();});
window.addEventListener('pointerup',function(){if(drag){drag.fixed=false;drag=null;}});
function visible(n){return n.seed||n.conf>=minc;}
function tick(){
  var i,j,a,b,dx,dy,d2,d,f;
  for(i=0;i<nodes.length;i++){a=nodes[i];if(!visible(a)){continue;}
    for(j=i+1;j<nodes.length;j++){b=nodes[j];if(!visible(b)){continue;}
      dx=a.x-b.x;dy=a.y-b.y;d2=dx*dx+dy*dy+0.01;if(d2>90000){continue;}d=Math.sqrt(d2);f=1800/d2;
      a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f;}}
  links.forEach(function(l){if(!visible(l.s)||!visible(l.t)){return;}
    dx=l.t.x-l.s.x;dy=l.t.y-l.s.y;d=Math.sqrt(dx*dx+dy*dy)+0.01;f=(d-90-(1-l.conf)*60)*0.02;
    l.s.vx+=dx/d*f;l.s.vy+=dy/d*f;l.t.vx-=dx/d*f;l.t.vy-=dy/d*f;});
  nodes.forEach(function(n){if(!visible(n)){return;}
    n.vx+=(W/2-n.x)*0.004;n.vy+=(H/2-n.y)*0.004;
    if(!n.fixed){n.x+=n.vx*alpha;n.y+=n.vy*alpha;}n.vx*=0.6;n.vy*=0.6;
    n.x=Math.max(20,Math.min(W-20,n.x));n.y=Math.max(20,Math.min(H-30,n.y));});
}
function draw(){
  nodes.forEach(function(n){var v=visible(n);n.g.style.display=v?'':'none';
    if(v){n.g.setAttribute('transform','translate('+n.x.toFixed(1)+','+n.y.toFixed(1)+')');n.c.setAttribute('opacity',(0.35+0.65*n.conf).toFixed(2));}});
  links.forEach(function(l){var v=visible(l.s)&&visible(l.t);l.el.style.display=v?'':'none';
    if(v){l.el.setAttribute('x1',l.s.x.toFixed(1));l.el.setAttribute('y1',l.s.y.toFixed(1));
      l.el.setAttribute('x2',l.t.x.toFixed(1));l.el.setAttribute('y2',l.t.y.toFixed(1));
      l.el.setAttribute('stroke-width',(0.6+3*l.conf).toFixed(2));l.el.setAttribute('stroke-opacity',(0.25+0.6*l.conf).toFixed(2));}});
}
function loop(){tick();draw();alpha*=0.992;if(alpha>0.02||drag){requestAnimationFrame(loop);}else{running=false;}}
function kick(){if(!running){running=true;requestAnimationFrame(loop);}}
var side=document.getElementById('side');
function pct(c){return Math.round(c*100)+'%';}
function lab(c){return c>=0.85?'alta':c>=0.6?'media':c>=0.3?'baja':'muy baja (hip\u00f3tesis)';}
function add(parent,tag,text,cls){var e=document.createElement(tag);e.textContent=text;if(cls){e.className=cls;}parent.appendChild(e);return e;}
function select(n){
  while(side.firstChild){side.removeChild(side.firstChild);}
  add(side,'h3',n.label);add(side,'p',n.type+(n.seed?' \u00b7 semilla':''),'mut');
  add(side,'p','Confianza estimada: '+pct(n.conf)+' ('+lab(n.conf)+')','conf');
  if(n.url&&/^https?:\/\//i.test(n.url)){var p=add(side,'p','');var a=document.createElement('a');
    a.href=n.url;a.rel='noopener noreferrer nofollow';a.target='_blank';a.textContent=n.url;p.appendChild(a);}
  var inc=links.filter(function(l){return l.t===n;});
  if(inc.length){add(side,'h4','C\u00f3mo se lleg\u00f3 aqu\u00ed');
    inc.forEach(function(l){var box=add(side,'div','','ev');add(box,'b',l.s.label+' \u2192 '+pct(l.conf));
      l.evidence.forEach(function(e){add(box,'div','\u2022 '+e.text+' ('+pct(e.conf)+')','mut');});});}
}
var rng=document.getElementById('min'),rv=document.getElementById('minv');
rng.addEventListener('input',function(){minc=rng.value/100;rv.textContent=rng.value+'%';alpha=0.6;kick();});
window.addEventListener('resize',function(){measure();});
kick();
})();
'''


def build_graph_html(res: Dict[str, Any]) -> str:
    nonce = secrets.token_urlsafe(16)
    data = json.dumps({"nodes": res["nodes"], "edges": res["edges"]}, ensure_ascii=True) \
        .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    obs_html = "".join(f"<li>{ICON.get(x.get('level'), '•')} {_h(x.get('text'))}</li>" for x in res.get("observations", []))
    legend = "".join(f'<span><i class="dot" style="background:{c}"></i>{_h(t)}</span>' for t, c in (
        ("email", "#4aa3ff"), ("username", "#ff8a2b"), ("perfil", "#2ecc71"), ("dominio", "#b266ff"),
        ("ip", "#ff5c8a"), ("servicio", "#f1c40f"), ("teléfono", "#1abc9c"), ("otro", "#9aa4b5")))
    return (
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\">"
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'\">"
        "<meta name=\"referrer\" content=\"no-referrer\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>LYRA PRO - Grafo</title><style>{_GRAPH_CSS}</style></head><body>"
        f"<header><h1>LYRA PRO · Grafo de correlación</h1><div class=\"sub\">Semillas: {_h(res['target'])} · {_h(now())} · "
        "opacidad y grosor = confianza estimada · arrastra nodos · clic para ver la evidencia</div></header>"
        f"<div class=\"bar\"><label>Confianza mínima <input id=\"min\" type=\"range\" min=\"0\" max=\"100\" value=\"0\"> "
        f"<b id=\"minv\">0%</b></label>{legend}</div><ul class=\"obs\">{obs_html}</ul>"
        "<main><svg id=\"g\"></svg><aside id=\"side\"><p class=\"mut\">Haz clic en un nodo para ver por qué está aquí.</p></aside></main>"
        f"<script type=\"application/json\" id=\"data\">{data}</script><script nonce=\"{nonce}\">{_GRAPH_JS}</script></body></html>")


# ==========================================================
# AUDITORÍA DE EXPOSICIÓN (datos propios o con autorización)
# ==========================================================
def exposure_level(score: int) -> str:
    return "BAJO" if score < 15 else "MODERADO" if score < 40 else "ALTO" if score < 70 else "CRÍTICO"


def exposure_audit(inputs: Dict[str, List[str]], breaches: bool = False) -> Dict[str, Any]:
    a = default_args(breaches=breaches, pivot=False)
    results: List[Dict[str, Any]] = []
    for em in inputs.get("emails", []):
        results += execute("email", em, default_args(breaches=breaches, pivot=True, no_log=True))
    for u in inputs.get("users", []):
        results += execute("username", u, a)
    for d in inputs.get("domains", []):
        results += execute("domain", d, a)
    for ip in inputs.get("ips", []):
        results += execute("ip", ip, a)
    for p in inputs.get("phones", []):
        results += execute("phone", p, a)
    findings: List[Dict[str, Any]] = []

    def add(points: int, text: str, action: str, detail: Optional[List[str]] = None) -> None:
        findings.append({"points": points, "text": text, "action": action, "detail": detail or []})

    seen_users: set = set()
    profile_list: List[Dict[str, str]] = []

    def account_review(ur: Dict[str, Any]) -> None:
        if "error" in ur or ur["target"].lower() in seen_users:
            return
        seen_users.add(ur["target"].lower())
        n = len(ur["found"])
        profile_list.extend({"name": p["name"], "url": p["url"]} for p in ur["found"])
        if n:
            add(min(30, 2 * n), f"{n} perfiles públicos con el username '{ur['target']}'",
                "Revisa cada uno: cierra los que no uses, quita datos personales de bio y foto y ajusta la privacidad. "
                "Comprueba que de verdad son tuyos (pueden ser homónimos).", [p["name"] for p in ur["found"]])

    for r in results:
        if "error" in r:
            add(0, f"{r.get('type', '?')} '{r.get('target')}': {r['error']}", "Corrige el dato e inténtalo de nuevo")
            continue
        t = r["type"]
        if t == "email":
            d = r["data"]
            bs = d.get("breaches")
            if bs and bs.get("breaches"):
                n = len(bs["breaches"])
                pw = sum(1 for b in bs["breaches"] if any("assword" in x for x in b["data"]))
                add(min(30, 6 * n) + min(10, 4 * pw), f"{r['target']}: {n} brechas conocidas ({pw} con contraseñas)",
                    "Cambia las contraseñas de esos servicios (y de cualquier sitio donde las reutilizaras), activa la "
                    "verificación en dos pasos y usa un gestor de contraseñas.",
                    [f"{b['name']} ({b['date']})" for b in bs["breaches"]])
            elif bs and not bs.get("enabled"):
                add(0, f"{r['target']}: brechas sin comprobar", "Define HIBP_API_KEY para comprobar brechas de tu email")
            g = d["gravatar"]
            if g.get("found"):
                acc = len(g.get("accounts", []))
                add(3 + min(9, 3 * acc) + (4 if g.get("display_name") or g.get("location") else 0),
                    f"{r['target']}: perfil público de Gravatar ({acc} cuentas enlazadas)",
                    "Revisa tu perfil en gravatar.com: elimina nombre, ubicación y cuentas enlazadas que no quieras "
                    "mostrar, o borra el perfil.", [a_.get("url") or "" for a_ in g.get("accounts", [])])
            if d["github"].get("users"):
                add(8, f"{r['target']}: aparece como email público en GitHub ({d['github']['users'][0]['login']})",
                    "En GitHub → Settings → Emails activa 'Keep my email address private' y revisa los commits antiguos.")
            if r.get("pivot"):
                account_review(r["pivot"])
        elif t == "username":
            account_review(r)
        elif t == "domain":
            d, dom = r["data"], r["target"]
            au, rd, has_mail = d["email_auth"], d["rdap"], bool(d["dns"].get("MX"))
            if has_mail:
                if au["spf_policy"] and "PERMISIVO" in au["spf_policy"]:
                    add(15, f"{dom}: SPF permisivo (+all)", "Cambia el SPF a '-all' o '~all' con solo tus emisores legítimos.")
                elif not au["spf"]:
                    add(8, f"{dom}: sin SPF", "Publica un TXT SPF: 'v=spf1 include:<tu proveedor> -all'.")
                if not au["dmarc"]:
                    add(8, f"{dom}: sin DMARC", f"Publica TXT en _dmarc.{dom}: 'v=DMARC1; p=none; rua=mailto:tu@correo' y "
                        "súbelo a quarantine/reject cuando verifiques que todo tu correo legítimo pasa SPF/DKIM.")
                elif au["dmarc_policy"] == "none":
                    add(4, f"{dom}: DMARC solo en modo monitor", "Sube la política a quarantine y luego a reject.")
                if not d["mail_extras"]["mta_sts"]:
                    add(2, f"{dom}: sin MTA-STS", "Publica MTA-STS para forzar cifrado TLS en el correo entrante.")
            if not d["dnssec"]:
                add(2, f"{dom}: sin DNSSEC", "Actívalo en tu registrador/proveedor DNS si lo soporta.")
            if not d["dns"].get("CAA"):
                add(2, f"{dom}: sin registros CAA", "Añade CAA para limitar qué CA puede emitir certificados.")
            exp = days_until((rd.get("events") or {}).get("expiration"))
            if exp is not None and exp < 30:
                add(6, f"{dom}: caduca en {exp} días", "Renueva el dominio y activa la renovación automática.")
            subs = (d.get("subdomains") or {}).get("subdomains") or []
            if len(subs) > 50:
                add(3, f"{dom}: {len(subs)} subdominios públicos en certificados",
                    "Revisa y da de baja subdominios que ya no uses (reducen la superficie expuesta).")
        elif t == "ip":
            sh = r["data"].get("shodan") or {}
            ports = [p for p in sh.get("ports", []) if p not in (80, 443)] if sh.get("found") else []
            if ports:
                add(min(16, 4 * len(ports)), f"{r['target']}: puertos no web indexados ({', '.join(map(str, ports))})",
                    "Cierra o restringe con firewall los servicios que no necesites exponer a Internet.")
        elif t == "phone":
            add(0, f"{r['data']['e164']}: no se puede comprobar automáticamente si aparece en Internet",
                "Busca tu número entre comillas en buscadores (usa el comando 'dorks') y pide la retirada donde aparezca.")
    findings.sort(key=lambda f: -f["points"])
    score = min(100, sum(f["points"] for f in findings))
    flat = [x for v in inputs.values() for x in v]
    o = [obs("bad" if f["points"] >= 10 else "warn" if f["points"] >= 4 else "info",
             f"(+{f['points']}) {f['text']} → {f['action']}") for f in findings]
    o.append(obs("info", "La puntuación es orientativa: suma señales públicas, no mide riesgo real."))
    return {"type": "exposure", "target": ", ".join(flat), "timestamp": now(), "score": score,
            "level": exposure_level(score), "findings": findings, "accounts_to_review": profile_list,
            "observations": o, "sources": results}


def render_exposure(r: Dict[str, Any]) -> str:
    sc = r["score"]
    col = C.GREEN if sc < 15 else C.YELLOW if sc < 40 else C.ORANGE if sc < 70 else C.RED
    bar = "█" * (sc // 5) + "░" * (20 - sc // 5)
    o = [hdr("🛡️  AUDITORÍA DE EXPOSICIÓN"), kv("Analizado", r["target"]),
         f"\n{C.CYAN}Nivel de exposición: {col}{C.BOLD}{r['level']}{C.RESET}  {col}{bar} {sc}/100{C.RESET}"]
    todo = [f for f in r["findings"] if f["points"] > 0]
    o.append(sec("Qué hacer primero"))
    if not todo:
        o.append(f"{C.GREEN}  ✅ No se detectaron señales de exposición relevantes{C.RESET}")
    for i, f in enumerate(todo[:10], 1):
        o.append(f"{C.WHITE}  {i}. {f['text']} {C.GRAY}(+{f['points']}){C.RESET}")
        o.append(f"{C.GRAY}     → {f['action']}{C.RESET}")
        for dtl in f["detail"][:8]:
            if dtl:
                o.append(f"{C.GRAY}       · {dtl}{C.RESET}")
    info = [f for f in r["findings"] if f["points"] == 0]
    if info:
        o.append(sec("Notas"))
        o += [f"{C.GRAY}  • {f['text']}{C.RESET}" for f in info]
    o.append(f"\n{C.GRAY}ℹ️ Puntuación orientativa. Úsala como lista de tareas, no como diagnóstico.{C.RESET}")
    return "\n".join(o)


# ==========================================================
# CASOS CON EVIDENCIA SELLADA + WATCH
# ==========================================================
CASES_DIR = HOME / "cases"
CASE_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
GENESIS = "0" * 64
IGNORE_KEYS = {"last_analysis_date", "timestamp", "not_found", "checked", "inconclusive", "possible", "raw_output", "local_times",
               "observations", "pivot", "closest", "domain_age_days"}
SOURCES_BY_TYPE = {
    "email": ["DNS público", "Gravatar", "GitHub API", "keys.openpgp.org", "rdap.org"],
    "domain": ["DNS público", "rdap.org", "crt.sh", "Wayback Machine", "Team Cymru (DNS)"],
    "ip": ["rdap.org", "Team Cymru (DNS)", "Tor Project", "DNS inverso"],
    "username": ["Perfiles públicos de cada sitio (URL en cada resultado)"],
    "phone": ["libphonenumber (datos locales)"],
    "threat": ["VirusTotal", "Google Safe Browsing", "abuse.ch", "OpenPhish", "Quad9/Cloudflare DNS", "Shodan InternetDB", "otras (ver cada resultado)"],
}


def _canon(o: Any) -> str:
    return json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def case_dir(name: str) -> Path:
    if not CASE_RE.match(name or ""):
        raise ValueError("Nombre de caso inválido (solo letras, números, '_' y '-', máx. 40)")
    return CASES_DIR / name


def case_meta(name: str) -> Dict[str, Any]:
    p = case_dir(name) / "case.json"
    if not p.exists():
        raise FileNotFoundError(f"El caso '{name}' no existe (usa: case new {name} --purpose ...)")
    return json.loads(p.read_text(encoding="utf-8"))


def case_expired(meta: Dict[str, Any]) -> bool:
    d = parse_date(meta.get("expires"))
    return bool(d and datetime.now(timezone.utc) > d)


def case_entries(name: str) -> List[Dict[str, Any]]:
    p = case_dir(name) / "entries.jsonl"
    if not p.exists():
        return []
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]


def case_new(name: str, purpose: str, ttl_days: int) -> Dict[str, Any]:
    d = case_dir(name)
    if d.exists():
        raise FileExistsError(f"El caso '{name}' ya existe")
    d.mkdir(parents=True, mode=0o700)
    created = datetime.now(timezone.utc)
    meta = {"name": name, "purpose": purpose, "purpose_text": PURPOSES[purpose], "created": created.isoformat(timespec="seconds"),
            "expires": (created + timedelta(days=ttl_days)).isoformat(timespec="seconds") if ttl_days > 0 else None,
            "tool": f"lyra_pro {__version__}"}
    (d / "case.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    (d / "entries.jsonl").write_text("", encoding="utf-8")
    return meta


def seal_entry(name: str, kind: str, target: str, data: Dict[str, Any]) -> Dict[str, Any]:
    entries = case_entries(name)
    e: Dict[str, Any] = {"seq": len(entries) + 1, "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                         "kind": kind, "target": target, "tool": f"lyra_pro {__version__}",
                         "sources": SOURCES_BY_TYPE.get(kind, []), "data": data,
                         "data_sha256": _sha(_canon(data)), "prev": entries[-1]["entry_hash"] if entries else GENESIS}
    e["entry_hash"] = _sha(_canon(e))
    with open(case_dir(name) / "entries.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(e, ensure_ascii=False, sort_keys=True, default=str) + "\n")
    return e


def case_verify(name: str) -> Tuple[bool, List[str], str]:
    problems, prev = [], GENESIS
    entries = case_entries(name)
    for i, e in enumerate(entries, 1):
        if e.get("seq") != i:
            problems.append(f"#{i}: numeración rota")
        if e.get("prev") != prev:
            problems.append(f"#{i}: la cadena no enlaza con la entrada anterior")
        if _sha(_canon(e.get("data"))) != e.get("data_sha256"):
            problems.append(f"#{i}: los datos fueron modificados")
        body = {k: v for k, v in e.items() if k != "entry_hash"}
        if _sha(_canon(body)) != e.get("entry_hash"):
            problems.append(f"#{i}: el hash de la entrada no coincide")
        prev = e.get("entry_hash", "")
    return (not problems), problems, prev


def latest_by_target(entries: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for e in entries:
        out[e["target"]] = e
    return out


def facts(o: Any, path: str = "") -> set:
    out: set = set()
    if isinstance(o, dict):
        for k, v in o.items():
            if k not in IGNORE_KEYS:
                out |= facts(v, f"{path}.{k}" if path else k)
    elif isinstance(o, list):
        for v in o:
            out.add(f"{path}[]={_canon(v)[:300]}" if isinstance(v, (dict, list)) else f"{path}[]={v}")
    else:
        out.add(f"{path}={o}")
    return out


def diff_data(old: Dict[str, Any], new: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    a, b = facts(old), facts(new)
    return sorted(b - a), sorted(a - b)


def case_run_target(name: str, target: str, kind: str, args: argparse.Namespace) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    k = detect_type(target) if kind == "auto" else kind
    if k == "username":
        target = target.lstrip("@")
    res = execute(k, target, default_args(breaches=getattr(args, "breaches", False), pivot=False,
                                          no_log=getattr(args, "no_log", False)))[0]
    return (None, res["error"]) if "error" in res else (res, None)


def cmd_case(args: argparse.Namespace) -> int:
    act, name = args.action, args.name
    CASES_DIR.mkdir(parents=True, exist_ok=True)
    try:
        if act == "list":
            print(hdr("📁 CASOS"))
            for d in sorted(p for p in CASES_DIR.iterdir() if p.is_dir()):
                try:
                    m = case_meta(d.name)
                except (OSError, ValueError):
                    continue
                st = f"{C.RED}CADUCADO{C.RESET}" if case_expired(m) else f"{C.GREEN}activo{C.RESET}"
                print(f"{C.WHITE}  {d.name:<20}{C.RESET}{len(case_entries(d.name)):>4} entradas · {m['purpose']} · "
                      f"expira {m['expires'] or 'nunca'} · {st}")
            return 0
        if act == "purge":
            n = 0
            for d in [p for p in CASES_DIR.iterdir() if p.is_dir()]:
                try:
                    if case_expired(case_meta(d.name)):
                        shutil.rmtree(d)
                        n += 1
                        print(f"{C.YELLOW}Eliminado caso caducado: {d.name}{C.RESET}")
                except (OSError, ValueError):
                    pass
            print(f"{n} caso(s) eliminados")
            return 0
        if not name:
            print(f"{C.RED}Indica el nombre del caso{C.RESET}", file=sys.stderr)
            return 2
        if act == "new":
            p = require_purpose(args)
            if not p:
                return 2
            m = case_new(name, p, args.ttl_days)
            print(f"{C.GREEN}✅ Caso '{name}' creado{C.RESET}\n{kv('Finalidad', m['purpose_text'])}\n"
                  f"{kv('Caduca', m['expires'] or 'nunca (--ttl-days 0)')}")
            return 0
        if act == "delete":
            if not args.yes:
                print(f"{C.RED}Esto borra el caso y su evidencia. Repite con --yes{C.RESET}", file=sys.stderr)
                return 2
            shutil.rmtree(case_dir(name))
            print("Caso eliminado")
            return 0
        meta = case_meta(name)
        if act == "add":
            if case_expired(meta):
                print(f"{C.RED}El caso ha caducado ({meta['expires']}). Usa 'case purge' o crea otro.{C.RESET}", file=sys.stderr)
                return 2
            if not args.target:
                print(f"{C.RED}Indica el objetivo{C.RESET}", file=sys.stderr)
                return 2
            res, err = case_run_target(name, args.target, args.type, args)
            if err:
                print(f"{C.RED}{err}{C.RESET}", file=sys.stderr)
                return 1
            e = seal_entry(name, res["type"], args.target.lstrip("@") if res["type"] == "username" else args.target, res)
            print(f"{C.GREEN}🔏 Entrada #{e['seq']} sellada{C.RESET}\n{kv('Datos SHA-256', e['data_sha256'])}\n"
                  f"{kv('Ancla (hash de cadena)', e['entry_hash'])}")
            return 0
        entries = case_entries(name)
        ok, problems, head = case_verify(name)
        if act == "verify":
            print(hdr(f"🔏 VERIFICACIÓN · {name}"))
            print(kv("Entradas", len(entries)), kv("Ancla actual", head), sep="\n")
            if ok:
                print(f"{C.GREEN}✅ Cadena íntegra: ninguna entrada ha sido alterada desde que se selló.{C.RESET}")
            else:
                print(f"{C.RED}❌ Se detectaron alteraciones:{C.RESET}")
                print("\n".join(f"{C.RED}  • {p}{C.RESET}" for p in problems))
            print(f"\n{C.GRAY}Guarda el ancla fuera de este equipo (email, impresión o servicio de sellado de tiempo): sin un "
                  f"ancla externa, quien controle los archivos podría reescribir toda la cadena.{C.RESET}")
            return 0 if ok else 1
        if act == "show":
            print(hdr(f"📁 CASO · {name}"))
            print(kv("Finalidad", meta["purpose_text"]), kv("Creado", meta["created"]),
                  kv("Caduca", meta["expires"] or "nunca"), kv("Integridad", "✅ íntegra" if ok else "❌ ALTERADA"), sep="\n")
            for t, e in latest_by_target(entries).items():
                print(f"{C.WHITE}  • {t}{C.GRAY} ({e['kind']}) · última entrada #{e['seq']} · {e['ts']}{C.RESET}")
            return 0
        results = [e["data"] for e in latest_by_target(entries).values()]
        if not results:
            print(f"{C.YELLOW}El caso está vacío{C.RESET}")
            return 1
        out_args = default_args(output=args.output, redact=args.redact, json=getattr(args, "json", False))
        if act == "graph":
            gr = correlate(results, redact=args.redact)
            if "error" in gr:
                print(f"{C.RED}{gr['error']}{C.RESET}", file=sys.stderr)
                return 1
            print(render(gr))
            if args.output:
                Path(args.output).write_text(build_graph_html(gr) if args.output.lower().endswith((".html", ".htm"))
                                             else json.dumps(gr, ensure_ascii=False, indent=2), encoding="utf-8")
                print(f"{C.GREEN}💾 Guardado en {args.output}{C.RESET}", file=sys.stderr)
            return 0
        if act == "report":
            head_card = {"type": "case", "target": name, "purpose": meta["purpose_text"], "created": meta["created"],
                         "expires": meta["expires"], "entries": len(entries), "chain_head": head, "chain_ok": ok,
                         "observations": [obs("ok" if ok else "bad", "Cadena de evidencia íntegra" if ok else "¡Cadena alterada!"),
                                          obs("info", "Anclaje: guarda el hash de cadena fuera de este equipo para probar el momento del sellado")]}
            emit([head_card] + results, out_args)
            return 0
    except (ValueError, FileNotFoundError, FileExistsError) as e:
        print(f"{C.RED}{e}{C.RESET}", file=sys.stderr)
        return 2
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    try:
        meta = case_meta(args.name)
    except (ValueError, FileNotFoundError) as e:
        print(f"{C.RED}{e}{C.RESET}", file=sys.stderr)
        return 2
    changed_any = False
    try:
        while True:
            if case_expired(meta):
                print(f"{C.RED}El caso ha caducado: detengo la vigilancia.{C.RESET}")
                return 2
            print(hdr(f"👁️  WATCH · {args.name} · {now()}"))
            for t, last in latest_by_target(case_entries(args.name)).items():
                res, err = case_run_target(args.name, t, last["kind"], args)
                if err:
                    print(f"{C.YELLOW}  ⚠️ {t}: {err}{C.RESET}")
                    continue
                added, removed = diff_data(last["data"], res)
                if not added and not removed:
                    print(f"{C.GREEN}  ✅ {t}: sin cambios{C.RESET}")
                    continue
                changed_any = True
                e = seal_entry(args.name, last["kind"], t, res)
                print(f"{C.ORANGE}  🔔 {t}: {len(added)} nuevos, {len(removed)} desaparecidos (entrada #{e['seq']} sellada){C.RESET}")
                print("\n".join(f"{C.GREEN}     + {x[:160]}{C.RESET}" for x in added[:25]))
                print("\n".join(f"{C.RED}     - {x[:160]}{C.RESET}" for x in removed[:25]))
            if not args.every:
                break
            time.sleep(args.every * 60)
    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}Vigilancia detenida{C.RESET}")
    return 10 if changed_any else 0


# ==========================================================
# COMANDOS: correlate / exposure
# ==========================================================
def cmd_correlate(args: argparse.Namespace, targets: List[str]) -> int:
    if not require_purpose(args):
        return 2
    results: List[Dict[str, Any]] = []
    for t in targets:
        print(f"{C.GRAY}Recopilando {t}...{C.RESET}", file=sys.stderr)
        results += execute("auto", t, default_args(pivot=True, no_log=getattr(args, "no_log", False),
                                                   threads=getattr(args, "threads", 20)))
    gr = correlate(results, redact=getattr(args, "redact", False))
    if "error" in gr:
        print(f"{C.RED}{gr['error']}{C.RESET}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps(gr, ensure_ascii=False, indent=2))
    else:
        print(render(gr))
    out = getattr(args, "output", None)
    if out:
        content = build_graph_html(gr) if out.lower().endswith((".html", ".htm")) else json.dumps(gr, ensure_ascii=False, indent=2)
        Path(out).write_text(content, encoding="utf-8")
        print(f"{C.GREEN}💾 Guardado en {out}{C.RESET}", file=sys.stderr)
    return 0


def cmd_exposure(args: argparse.Namespace) -> int:
    inputs = {"emails": args.email or [], "users": [u.lstrip("@") for u in (args.user or [])],
              "domains": args.domain or [], "phones": args.phone or [], "ips": args.ip or []}
    if not any(inputs.values()):
        print(f"{C.RED}Indica algo que auditar: --email, --user, --domain, --phone o --ip{C.RESET}", file=sys.stderr)
        return 2
    if not require_purpose(args, allowed=["own", "authorized"]):
        return 2
    res = exposure_audit(inputs, breaches=bool(os.environ.get("HIBP_API_KEY")))
    emit([res], args)
    if getattr(args, "graph", None):
        gr = correlate(res["sources"], redact=getattr(args, "redact", False))
        if "error" not in gr:
            Path(args.graph).write_text(build_graph_html(gr), encoding="utf-8")
            print(f"{C.GREEN}🕸️  Grafo guardado en {args.graph}{C.RESET}", file=sys.stderr)
    return 0


# ==========================================================
# ANALIZADOR DE CABECERAS DE EMAIL (local, defensivo)
# Solo lee las cabeceras: el cuerpo y los adjuntos NO se leen.
# ==========================================================
MAX_HEADER_BYTES = 2_000_000
BRANDS = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "facebook", "instagram", "linkedin",
          "dhl", "fedex", "ups", "bbva", "santander", "caixabank", "correos", "whatsapp", "binance",
          "coinbase", "dropbox", "docusign", "adobe", "outlook", "office365", "icloud", "telegram"]
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "@": "a"})


def extract_headers(text: str) -> str:
    """Devuelve solo el bloque de cabeceras (hasta la primera línea en blanco)."""
    text = text.replace("\r\n", "\n").replace("\r", "\n").lstrip("\n")
    lines = text.split("\n")
    if lines and lines[0].startswith("From ") and ":" not in lines[0].split(" ", 1)[0]:
        lines = lines[1:]  # línea 'From ' de formato mbox
    out: List[str] = []
    for ln in lines:
        if not ln.strip():
            break
        out.append(ln)
    return "\n".join(out)


def read_headers_input(path: Optional[str]) -> str:
    if path and path != "-":
        with open(path, "rb") as f:
            raw = f.read(MAX_HEADER_BYTES + 1)
        if len(raw) > MAX_HEADER_BYTES:
            raise ValueError("Archivo demasiado grande (máx. 2 MB)")
        return extract_headers(raw.decode("utf-8", "replace"))
    if sys.stdin.isatty():
        print(f"{C.CYAN}Pega las cabeceras completas y termina con una línea que diga FIN (o Ctrl-D):{C.RESET}")
    lines, size = [], 0
    for ln in sys.stdin:
        if ln.strip() == "FIN":
            break
        size += len(ln)
        if size > MAX_HEADER_BYTES:
            raise ValueError("Entrada demasiado grande (máx. 2 MB)")
        lines.append(ln)
    return extract_headers("".join(lines))


def _unfold(v: Optional[str]) -> str:
    return re.sub(r"\s+", " ", v).strip() if v else ""


def _dec(v: str) -> str:
    try:
        return str(email_header.make_header(email_header.decode_header(v)))
    except Exception:
        return v


def _addr_domain(addr: str) -> str:
    return addr.rsplit("@", 1)[1].strip().lower().rstrip(".>") if "@" in addr else ""


def _aligned(a: str, b: str) -> bool:
    return bool(a and b and (a == b or a.endswith("." + b) or b.endswith("." + a)))


_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne"}


def _sld(domain: str) -> str:
    parts = domain.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return parts[-3]  # amazon.co.uk → amazon
    return parts[-2] if len(parts) >= 2 else domain


def _unicode_domain(domain: str) -> str:
    try:
        return domain.encode("ascii").decode("idna")
    except Exception:
        return domain


def _scripts(domain: str) -> set:
    out = set()
    for ch in _unicode_domain(domain):
        if ord(ch) > 127 and ch.isalpha():
            out.add(unicodedata.name(ch, "UNKNOWN").split(" ")[0])
    return out


def _is_global(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def parse_received(h: str) -> Dict[str, Any]:
    h = _unfold(h)
    dt = None
    if ";" in h:
        h, _, d = h.rpartition(";")
        try:
            dt = email_utils.parsedate_to_datetime(d.strip())
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            dt = None
    ips: List[str] = []
    for m in re.finditer(r"[\[(](?:IPv6:)?([0-9A-Fa-f:.]{3,45})[\])]", h):
        try:
            ip = str(ipaddress.ip_address(m.group(1)))
        except ValueError:
            continue
        if ip not in ips:
            ips.append(ip)
    frm, by, wth = (re.search(rf"\b{k}\s+(\S+)", h, re.I) for k in ("from", "by", "with"))
    return {"from": frm.group(1) if frm else None, "by": by.group(1) if by else None,
            "with": wth.group(1) if wth else None, "ips": ips, "public_ips": [i for i in ips if _is_global(i)],
            "date": dt.isoformat() if dt else None, "_dt": dt}


LEGIT_BRAND_DOMAINS = ("googleapis.com", "googleusercontent.com", "googlemail.com", "gstatic.com", "amazonaws.com",
                       "amazon-adsystem.com", "microsoftonline.com", "office365.com", "windows.net", "azure.com",
                       "live.com", "apple.com", "icloud.com")


def lookalike_brand(domain: str) -> Optional[str]:
    """Marca que el dominio parece imitar (heurística: puede dar falsos positivos).
    Marca solo si un trozo del dominio ES la marca (tras normalizar 0→o, 1→l...) o la contiene siendo larga."""
    uni = _unicode_domain(domain).lower()
    if any(uni == d or uni.endswith("." + d) for d in LEGIT_BRAND_DOMAINS):
        return None
    sld = _sld(uni)
    for b in BRANDS:
        if sld == b:
            return None  # dominio propio de la marca (paypal.com, paypal.es, amazon.co.uk...)
    tokens = [t for lab in uni.split(".")[:-1] for t in re.split(r"[-_]", lab) if t]
    for tok in tokens:
        norm = tok.translate(_LEET).replace("rn", "m").replace("vv", "w")
        for b in BRANDS:
            if norm == b or (len(b) >= 6 and b in norm):
                return b
    return None


def analyze_headers(text: str, enrich: bool = False) -> Dict[str, Any]:
    msg = email_parser.HeaderParser().parsestr(text)
    if not msg.keys():
        return {"type": "headers", "target": "(vacío)", "error": "No se encontraron cabeceras válidas"}

    def g(name: str) -> str:
        return _unfold(msg.get(name))

    name, addr = email_utils.parseaddr(_dec(g("From")))
    from_dom = _addr_domain(addr)
    rp_addr = email_utils.parseaddr(g("Return-Path"))[1]
    rp_dom = _addr_domain(rp_addr)
    rt_name, rt_addr = email_utils.parseaddr(_dec(g("Reply-To")))
    rt_dom = _addr_domain(rt_addr)
    mid_dom = _addr_domain(g("Message-ID").strip("<>"))

    allres: Dict[str, List[str]] = {"spf": [], "dkim": [], "dmarc": [], "arc": []}
    for h in msg.get_all("Authentication-Results") or []:
        for m in re.finditer(r"\b(spf|dkim|dmarc|arc)\s*=\s*([a-z]+)", _unfold(h), re.I):
            allres[m.group(1).lower()].append(m.group(2).lower())
    rs = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)", g("Received-SPF"), re.I)
    if rs and not allres["spf"]:
        allres["spf"].append(rs.group(1).lower())
    auth = {k: ("pass" if "pass" in v else v[0]) if v else None for k, v in allres.items()}

    sigs = []
    for h in msg.get_all("DKIM-Signature") or []:
        h = _unfold(h)
        pick = lambda k: (re.search(rf"\b{k}=([^;\s]+)", h) or [None, None])[1]
        sigs.append({"d": (pick("d") or "").lower(), "s": pick("s"), "a": pick("a")})

    hops = [parse_received(h) for h in reversed(msg.get_all("Received") or [])]  # origen → destino
    prev = None
    for hp in hops:
        dt = hp["_dt"]
        hp["delay_s"] = int((dt - prev).total_seconds()) if dt and prev else None
        prev = dt or prev
    origin_ip = next((ip for hp in hops for ip in hp["public_ips"]), None)
    xip = g("X-Originating-IP").strip("[]") or None

    data: Dict[str, Any] = {
        "from_name": name, "from_addr": addr, "from_domain": from_dom, "reply_to": rt_addr or None,
        "return_path": rp_addr or None, "to": _dec(g("To")) or None, "subject": _dec(g("Subject")) or None,
        "date": g("Date") or None, "message_id": g("Message-ID") or None, "auth": auth, "dkim_signatures": sigs,
        "hops": [{k: v for k, v in hp.items() if k != "_dt"} for hp in hops], "origin_ip": origin_ip,
        "x_originating_ip": xip, "mailer": g("X-Mailer") or g("User-Agent") or None,
        "bulk": bool(g("List-Unsubscribe") or g("List-Id")), "arc": bool(msg.get_all("ARC-Seal"))}

    sig: List[Dict[str, str]] = []

    def add(level: str, text_: str) -> None:
        sig.append(obs(level, text_))

    # --- autenticación ---
    if not any(auth[k] for k in ("spf", "dkim", "dmarc")):
        add("info", "Sin Authentication-Results: no se puede verificar la autenticación (cabecera ausente o incompleta)")
    if auth["dmarc"] == "fail":
        add("bad", "DMARC FALLÓ: el dominio del remitente no autoriza este mensaje")
    elif auth["dmarc"] == "pass":
        add("ok", "DMARC correcto")
    if auth["spf"] in ("fail", "softfail", "permerror"):
        add("bad" if auth["spf"] == "fail" else "warn", f"SPF {auth['spf']}: el servidor emisor no está autorizado por el dominio")
    elif auth["spf"] == "pass":
        add("ok", "SPF correcto")
    if allres["dkim"] and "pass" not in allres["dkim"]:
        if set(allres["dkim"]) == {"none"}:
            add("warn", "Sin firma DKIM: el mensaje no se puede verificar criptográficamente")
        else:
            add("warn", f"DKIM no válido ({', '.join(sorted(set(allres['dkim'])))})")
    elif auth["dkim"] == "pass":
        add("ok", "Firma DKIM válida")
    for s in sigs:
        if s["a"] and "sha1" in s["a"].lower():
            add("warn", f"Firma DKIM con algoritmo débil ({s['a']})")
        if s["d"] and from_dom and not _aligned(s["d"], from_dom) and auth["dmarc"] != "pass":
            add("warn", f"La firma DKIM es de '{s['d']}', no del dominio del remitente '{from_dom}'")
    # --- identidad del remitente ---
    if from_dom and rp_dom and not _aligned(from_dom, rp_dom):
        add("warn", f"Return-Path ({rp_dom}) no coincide con el dominio del From ({from_dom}); normal en listas y servicios de envío")
    if rt_dom and from_dom and not _aligned(rt_dom, from_dom):
        add("bad" if rt_dom in FREE_PROVIDERS and from_dom not in FREE_PROVIDERS else "warn",
            f"Reply-To apunta a otro dominio ({rt_dom}): las respuestas no irían al remitente aparente")
    shown = re.search(r"[\w.+\-]+@([\w\-]+\.[\w.\-]+)", name or "")
    if shown and shown.group(1).lower() != from_dom:
        add("bad", f"El nombre visible muestra una dirección distinta ({shown.group(0)}) a la real ({addr})")
    else:
        sd = re.search(r"\b([a-z0-9\-]+\.(?:com|net|org|es|io|co|info|xyz|ru|de|uk|top|online))\b", (name or "").lower())
        if sd and not _aligned(sd.group(1), from_dom):
            add("warn", f"El nombre visible menciona '{sd.group(1)}' pero el remitente real es '{from_dom}'")
    low = (name or "").lower()
    for b in BRANDS:
        if b in low and from_dom and _sld(from_dom) != b and not from_dom.endswith(f".{b}.com"):
            add("warn", f"El nombre visible menciona '{b}' pero el dominio del remitente es '{from_dom}'")
            break
    if from_dom:
        sc = _scripts(from_dom)
        if from_dom.startswith("xn--") or ".xn--" in from_dom or sc:
            non_latin = sc - {"LATIN"}
            add("bad" if non_latin else "warn",
                f"Dominio con caracteres internacionales ({_unicode_domain(from_dom)}): posible homógrafo"
                + (f" [{', '.join(sorted(non_latin))}]" if non_latin else ""))
        brand = lookalike_brand(from_dom)
        if brand:
            add("warn", f"El dominio '{from_dom}' parece imitar a '{brand}' (heurística: revisa a mano)")
    if mid_dom and from_dom and not _aligned(mid_dom, from_dom):
        add("info", f"El Message-ID viene de otro dominio ({mid_dom}); habitual con servicios de envío")
    # --- fechas y ruta ---
    dts = [hp["_dt"] for hp in hops if hp["_dt"]]
    try:
        hdr_dt = email_utils.parsedate_to_datetime(g("Date")) if g("Date") else None
        if hdr_dt and hdr_dt.tzinfo is None:
            hdr_dt = hdr_dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        hdr_dt = None
    if hdr_dt and dts:
        skew = (hdr_dt - min(dts)).total_seconds()
        if skew > 86400:
            add("warn", "La fecha del mensaje es posterior a su primer salto: fecha manipulada o reloj incorrecto")
        elif skew < -2 * 86400:
            add("info", f"La fecha del mensaje es {abs(int(skew // 86400))} días anterior a su entrega")
    elif g("Date") and not hdr_dt:
        add("warn", "Cabecera Date no interpretable")
    if any(hp["delay_s"] is not None and hp["delay_s"] < -300 for hp in hops):
        add("warn", "Marcas de tiempo de los saltos en orden inconsistente (relojes desajustados o cabeceras añadidas a mano)")
    if len(hops) > 8:
        add("info", f"Ruta larga: {len(hops)} saltos")
    if not g("Message-ID"):
        add("warn", "Sin Message-ID (los servidores legítimos siempre lo añaden)")
    if xip:
        add("info", "Incluye X-Originating-IP: identifica la red del remitente; trátala como dato personal")
    if data["bulk"]:
        add("info", "Mensaje de lista o envío masivo (List-Unsubscribe / List-Id)")
    # --- enriquecimiento opcional: solo consultas DNS públicas ---
    if enrich:
        if not HAS_DNS:
            add("info", "Enriquecimiento no disponible: falta dnspython")
        else:
            en: Dict[str, Any] = {}
            if from_dom:
                en["from_domain_auth"] = email_auth(from_dom)
                if not en["from_domain_auth"]["dmarc"]:
                    add("warn", f"'{from_dom}' no publica DMARC: cualquiera puede suplantarlo con más facilidad")
            if origin_ip:
                en["origin"] = {"ip": origin_ip, **asn_lookup(origin_ip), "tor_exit": is_tor_exit(origin_ip)}
                if en["origin"].get("tor_exit"):
                    add("warn", "El primer salto público es un nodo de salida de Tor")
                try:
                    lvl = run_threat(origin_ip, ThreatOpts(keyless=True)).get("data", {}).get("level")
                    en["origin"]["reputation"] = lvl
                    if lvl in ("PELIGROSO", "SOSPECHOSO"):
                        add("bad" if lvl == "PELIGROSO" else "warn", f"La IP del primer salto público tiene reputación {lvl.lower()} (fuentes sin clave)")
                except Exception:
                    pass
            data["enrich"] = en
    weights = {"bad": 3, "warn": 1}
    score = sum(weights.get(x["level"], 0) for x in sig)
    verdict = "PROBABLE SUPLANTACIÓN / PHISHING" if score >= 3 else "SOSPECHOSO" if score >= 1 else "SIN SEÑALES TÉCNICAS"
    data["score"], data["verdict"] = score, verdict
    sig.sort(key=lambda x: {"bad": 0, "warn": 1, "info": 2, "ok": 3}.get(x["level"], 4))
    sig.append(obs("info", "Análisis solo técnico: no evalúa el contenido ni los enlaces, y las cabeceras pueden falsificarse "
                           "(solo son fiables las que añadió TU servidor de correo, las de arriba)."))
    return {"type": "headers", "target": data["subject"] or addr or "(sin asunto)", "timestamp": now(),
            "data": data, "observations": sig}


def render_headers(r: Dict[str, Any]) -> str:
    d = r["data"]
    col = C.RED if d["score"] >= 3 else C.YELLOW if d["score"] >= 1 else C.GREEN
    o = [hdr("📨 ANÁLISIS DE CABECERAS"), f"\n{C.CYAN}Veredicto: {col}{C.BOLD}{d['verdict']}{C.RESET}"
                                          f"{C.GRAY}  (señales ponderadas: {d['score']}){C.RESET}"]
    for k, lbl in (("subject", "Asunto"), ("date", "Fecha"), ("to", "Para"), ("message_id", "Message-ID"), ("mailer", "Cliente")):
        if d.get(k):
            o.append(kv(lbl, d[k]))
    o.append(kv("De", f"{d['from_name']} <{d['from_addr']}>" if d["from_name"] else d["from_addr"]))
    if d.get("reply_to"):
        o.append(kv("Reply-To", d["reply_to"]))
    if d.get("return_path"):
        o.append(kv("Return-Path", d["return_path"]))
    o.append(sec("Autenticación"))
    for k in ("spf", "dkim", "dmarc"):
        v = d["auth"].get(k)
        c = C.GREEN if v == "pass" else C.RED if v in ("fail", "softfail", "permerror") else C.GRAY
        o.append(f"{C.WHITE}  {k.upper():<6}{c}{v or 'sin dato'}{C.RESET}")
    for s in d["dkim_signatures"]:
        o.append(f"{C.GRAY}  firma DKIM: d={s['d']} s={s['s']} a={s['a']}{C.RESET}")
    if d["hops"]:
        o.append(sec("Ruta (de origen a destino)"))
        for i, hp in enumerate(d["hops"], 1):
            dl = f"  +{hp['delay_s']}s" if hp.get("delay_s") is not None else ""
            ips = ", ".join(hp["ips"]) or "—"
            o.append(f"{C.WHITE}  {i}. {hp['from'] or '?'} → {hp['by'] or '?'}{C.GRAY}  [{ips}]{dl}{C.RESET}")
    if d.get("origin_ip"):
        o.append(kv("\n  Primer salto público", d["origin_ip"]))
    en = d.get("enrich", {}).get("origin")
    if en:
        o.append(kv("  Red del origen", f"AS{en.get('asn')} {en.get('org', '')} ({en.get('country')})"))
    return "\n".join(o) + C.RESET


def cmd_headers(args: argparse.Namespace) -> int:
    try:
        text = read_headers_input(getattr(args, "file", None))
    except (OSError, ValueError) as e:
        print(f"{C.RED}{e}{C.RESET}", file=sys.stderr)
        return 2
    if not getattr(args, "no_log", False):
        audit("headers", "(cabeceras locales)")
    res = analyze_headers(text, enrich=getattr(args, "enrich", False))
    emit([res], args)
    return 1 if "error" in res else 0


_IPV4_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b")
_IPV6_RE = re.compile(r"\b((?:[0-9A-Fa-f]{1,4}:){2})(?:[0-9A-Fa-f]{0,4}:){1,5}[0-9A-Fa-f]{0,4}\b")


def redact_ips(o: Any) -> Any:
    if isinstance(o, str):
        return _IPV6_RE.sub(lambda m: m.group(1) + "x:x:x", _IPV4_RE.sub(lambda m: m.group(1) + ".x", o))
    if isinstance(o, dict):
        return {k: redact_ips(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [redact_ips(v) for v in o]
    return o


# ==========================================================
# ANÁLISIS DE AMENAZAS: reputación de URL, dominio, IP y hash
# Solo CONSULTAS de lectura a servicios públicos. LYRA nunca visita la
# URL, no escanea puertos, no descarga muestras y no sube archivos.
# ==========================================================
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sanitize_obj(o: Any) -> Any:
    """Quita caracteres de control (p. ej. secuencias ANSI) de datos no confiables antes de pintarlos en la terminal."""
    if isinstance(o, str):
        return CTRL_RE.sub("", o)
    if isinstance(o, dict):
        return {k: sanitize_obj(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [sanitize_obj(v) for v in o]
    return o


KEY_INFO = {
    "VT_API_KEY": ("VirusTotal", "https://www.virustotal.com/gui/join-us"),
    "GSB_API_KEY": ("Google Safe Browsing", "https://developers.google.com/safe-browsing/v4/get-started"),
    "ABUSEIPDB_API_KEY": ("AbuseIPDB", "https://www.abuseipdb.com/register"),
    "ABUSECH_API_KEY": ("abuse.ch (URLhaus, ThreatFox, MalwareBazaar)", "https://auth.abuse.ch/"),
    "OTX_API_KEY": ("AlienVault OTX", "https://otx.alienvault.com/"),
    "GREYNOISE_API_KEY": ("GreyNoise", "https://www.greynoise.io/"),
}
HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly", "shorturl.at", "t.ly"}
RISKY_TLDS = {"xyz", "top", "click", "work", "zip", "mov", "country", "gq", "tk", "ml", "cf", "ga", "rest", "support", "loan"}
EXEC_EXT = (".exe", ".scr", ".js", ".vbs", ".jar", ".apk", ".msi", ".iso", ".img", ".lnk", ".hta", ".bat", ".cmd", ".ps1")
LOGIN_WORDS = ("login", "signin", "verify", "account", "secure", "update", "password", "confirm", "wallet")
WEAK_SOURCES = {"Heurística local de URL", "Edad del dominio (RDAP)", "Tor Project (nodos de salida)"}
_STATE_ORDER = {"flagged": 0, "clean": 1, "unknown": 2, "error": 3, "skipped": 4}


@dataclass
class ThreatOpts:
    submit: bool = False       # pedir a VirusTotal un análisis nuevo (VT visitará la URL)
    yes: bool = False          # confirmación no interactiva del envío
    local_only: bool = False   # solo fuentes que NO reciben la URL (heurística + feed local)
    keyless: bool = False      # no usar fuentes con clave aunque estén configuradas
    strip_query: bool = False  # quitar ?parámetros y #fragmento antes de consultar a terceros


def opts_from_args(a: Any) -> ThreatOpts:
    return ThreatOpts(submit=getattr(a, "submit", False), yes=getattr(a, "yes", False),
                      local_only=getattr(a, "local_only", False), keyless=getattr(a, "keyless", False),
                      strip_query=getattr(a, "strip_query", False))


def refang(s: str) -> str:
    s = re.sub(r"^hxxp", "http", s.strip(), flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("[:]", ":"), ("[://]", "://"), ("[at]", "@")):
        s = s.replace(a, b)
    return s


def defang(s: str) -> str:
    """Evita enlaces clicables accidentales a indicadores maliciosos."""
    m = re.match(r"^(https?)://([^/?#]*)(.*)$", s, re.I | re.S)
    if m:
        return "hxxp" + m.group(1)[4:] + "://" + m.group(2).replace(".", "[.]") + m.group(3)
    return s.replace(".", "[.]") if DOMAIN_RE.match(s) else s


def registered_domain(host: str) -> str:
    parts = host.lower().rstrip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def threat_kind(raw: str) -> Tuple[Optional[str], str]:
    t = refang(raw)
    if re.match(r"^https?://", t, re.I):
        return "url", t
    try:
        ipaddress.ip_address(t.strip("[]"))
        return "ip", t.strip("[]")
    except ValueError:
        pass
    if re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", t):
        return "hash", t.lower()
    try:
        if os.path.exists(t) and stat.S_ISREG(os.stat(t).st_mode):
            return "file", t
    except (OSError, ValueError):
        pass
    d = normalize_domain(t)
    if DOMAIN_RE.match(d):
        return "domain", d
    return None, t


def hash_file(path: str, limit: int = 4 * 1024 ** 3) -> Dict[str, Any]:
    """Calcula los hashes en local (el archivo NUNCA se sube a ningún servicio)."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("No es un archivo regular")
    if st.st_size > limit:
        raise ValueError("Archivo demasiado grande (máx. 4 GB)")
    h = {k: hashlib.new(k) for k in ("md5", "sha1", "sha256")}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            for x in h.values():
                x.update(chunk)
    return {"name": os.path.basename(path), "size": st.st_size, **{k: v.hexdigest() for k, v in h.items()}}


def http_post(url: str, data: Optional[Dict[str, str]] = None, json_body: Optional[Dict[str, Any]] = None,
              headers: Optional[Dict[str, str]] = None, timeout: Tuple[int, int] = (5, 20),
              max_bytes: int = 1_000_000) -> Resp:
    s = requests.Session()
    s.max_redirects = 5
    s.headers.update(HEADERS)
    if headers:
        s.headers.update(headers)
    try:
        with s.post(url, data=data, json=json_body, timeout=timeout, allow_redirects=True, stream=True) as r:
            buf = b""
            for chunk in r.iter_content(8192):
                buf += chunk
                if len(buf) >= max_bytes:
                    break
            return Resp(r.status_code, r.url, buf.decode(r.encoding or "utf-8", errors="replace"))
    except requests.exceptions.Timeout:
        return Resp(0, url, "", "timeout")
    except requests.RequestException:
        return Resp(0, url, "", "other")
    finally:
        s.close()


def _jload(r: Resp) -> Any:
    try:
        return json.loads(r.text)
    except ValueError:
        return None


def S(source: str, access: str, state: str, summary: str, points: int = 0,
      details: Optional[Dict[str, Any]] = None, hint: Optional[str] = None) -> Dict[str, Any]:
    out = {"source": source, "access": access, "state": state, "summary": str(summary)[:240], "points": points,
           "details": details or {}}
    if hint:
        out["hint"] = hint
    return out


def _skipped(source: str, env: str, access: str = "key") -> Dict[str, Any]:
    return S(source, access, "skipped", f"sin clave: define {env}", hint=KEY_INFO[env][1])


# ---------- VirusTotal (clave propia; la API gratuita permite ~4 consultas/min) ----------
_VT_LOCK = threading.Lock()
_VT_LAST = [0.0]


def vt_wait() -> None:
    gap = float(os.environ.get("VT_MIN_INTERVAL", "15.5"))
    with _VT_LOCK:
        wait = _VT_LAST[0] + gap - time.time()
        if wait > 0:
            print(f"{C.GRAY}  (VirusTotal gratuito: esperando {wait:.0f}s por su límite de 4 consultas/min){C.RESET}",
                  file=sys.stderr)
            time.sleep(wait)
        _VT_LAST[0] = time.time()


def vt_request(path: str, post: Optional[Dict[str, str]] = None) -> Resp:
    vt_wait()
    h = {"x-apikey": os.environ.get("VT_API_KEY", ""), "accept": "application/json"}
    url = "https://www.virustotal.com/api/v3/" + path
    if post is not None:
        return http_post(url, data=post, headers=h, timeout=(6, 25))
    return http_get(url, timeout=(6, 25), max_bytes=3_000_000, headers=h)


def _vt_parse(attrs: Dict[str, Any], stats_key: str = "last_analysis_stats", res_key: str = "last_analysis_results"):
    stats = attrs.get(stats_key) or {}
    m, s_ = int(stats.get("malicious", 0) or 0), int(stats.get("suspicious", 0) or 0)
    total = sum(int(stats.get(k, 0) or 0) for k in ("malicious", "suspicious", "harmless", "undetected"))
    engines = sorted(f"{e}: {i.get('result') or i.get('category')}" for e, i in (attrs.get(res_key) or {}).items()
                     if isinstance(i, dict) and i.get("category") in ("malicious", "suspicious"))[:12]
    return m, s_, total, engines, stats


def src_virustotal(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "VirusTotal"
    if not os.environ.get("VT_API_KEY"):
        return _skipped(name, "VT_API_KEY")
    gui = {"url": "url", "ip": "ip-address", "domain": "domain", "hash": "file"}[kind]
    if kind == "url":
        ident = base64.urlsafe_b64encode(ind.encode()).decode().rstrip("=")
        path = f"urls/{ident}"
    else:
        path = {"ip": f"ip_addresses/{ind}", "domain": f"domains/{ind}", "hash": f"files/{ind}"}[kind]
    r = vt_request(path)
    attrs: Dict[str, Any] = {}
    stats_key, res_key, vid = "last_analysis_stats", "last_analysis_results", None
    if r.status == 401 or r.status == 403:
        return S(name, "key", "error", "clave de VirusTotal inválida o sin permiso")
    if r.status == 429:
        return S(name, "key", "error", "límite de la API de VirusTotal alcanzado: espera un minuto o revisa tu cuota")
    if r.status == 404:
        if kind == "url" and opts.submit:
            sub = vt_request("urls", post={"url": ind})
            j = _jload(sub) if sub.status == 200 else None
            aid = (j or {}).get("data", {}).get("id")
            if not aid:
                return S(name, "key", "error", "no se pudo enviar la URL a VirusTotal")
            for _ in range(4):
                ra = vt_request(f"analyses/{aid}")
                ja = _jload(ra) or {}
                at = ja.get("data", {}).get("attributes", {})
                if at.get("status") == "completed":
                    attrs, stats_key, res_key = at, "stats", "results"
                    vid = ident
                    break
            if not attrs:
                return S(name, "key", "unknown", "análisis enviado pero aún en curso: repite la consulta en unos minutos")
        else:
            hint = "usa --submit para pedir un análisis nuevo (VirusTotal visitará la URL)" if kind == "url" else None
            return S(name, "key", "unknown", "VirusTotal no tiene análisis de este indicador", hint=hint)
    elif r.status == 200:
        j = _jload(r) or {}
        attrs = j.get("data", {}).get("attributes", {})
        vid = j.get("data", {}).get("id")
    else:
        return S(name, "key", "error", f"respuesta inesperada (HTTP {r.status or r.error})")
    m, s_, total, engines, stats = _vt_parse(attrs, stats_key, res_key)
    points = min(60, 8 * m + 3 * s_)
    link = f"https://www.virustotal.com/gui/{gui}/{vid or ind}"
    details: Dict[str, Any] = {"stats": stats, "engines": engines, "link": link,
                               "reputation": attrs.get("reputation"), "tags": (attrs.get("tags") or [])[:10]}
    if kind == "ip":
        details.update({"as_owner": attrs.get("as_owner"), "country": attrs.get("country")})
    elif kind == "hash":
        pc = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
        details.update({"nombre": attrs.get("meaningful_name"), "tipo": attrs.get("type_description"),
                        "etiqueta_amenaza": pc})
    elif kind == "url":
        details["http"] = attrs.get("last_http_response_code")
    summary = f"{m} motor(es) lo marcan malicioso y {s_} sospechoso de {total}" if total else "sin resultados de motores"
    state = "flagged" if (m + s_) >= 1 else ("clean" if total else "unknown")
    return S(name, "key", state, summary, points, details)


# ---------- Fuentes con clave gratuita ----------
def src_gsb(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "Google Safe Browsing"
    key = os.environ.get("GSB_API_KEY")
    if not key:
        return _skipped(name, "GSB_API_KEY")
    body = {"client": {"clientId": "lyra-pro", "clientVersion": __version__},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                           "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": ind if kind == "url" else f"http://{ind}/"}]}}
    r = http_post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={quote(key)}", json_body=body,
                  timeout=(6, 15))
    if r.status in (400, 403):
        return S(name, "key", "error", "clave inválida o API no habilitada en tu proyecto de Google")
    j = _jload(r) if r.status == 200 else None
    if j is None:
        return S(name, "key", "error", f"sin respuesta (HTTP {r.status or r.error})")
    matches = j.get("matches") or []
    if matches:
        kinds = sorted({m.get("threatType", "?") for m in matches})
        return S(name, "key", "flagged", f"listado por Google como: {', '.join(kinds)}", 60, {"tipos": kinds})
    return S(name, "key", "clean", "no figura en las listas de Google Safe Browsing")


def src_abuseipdb(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "AbuseIPDB"
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        return _skipped(name, "ABUSEIPDB_API_KEY")
    r = http_get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={quote(ind)}&maxAgeInDays=90", timeout=(5, 15),
                 headers={"Key": key, "Accept": "application/json"})
    if r.status in (401, 403):
        return S(name, "key", "error", "clave de AbuseIPDB inválida")
    if r.status == 429:
        return S(name, "key", "error", "límite diario de AbuseIPDB alcanzado")
    d = (_jload(r) or {}).get("data") if r.status == 200 else None
    if not d:
        return S(name, "key", "error", f"sin respuesta (HTTP {r.status or r.error})")
    score = int(d.get("abuseConfidenceScore", 0) or 0)
    det = {"reportes_90d": d.get("totalReports"), "usuarios_distintos": d.get("numDistinctUsers"),
           "ultimo_reporte": d.get("lastReportedAt"), "isp": d.get("isp"), "uso": d.get("usageType"),
           "pais": d.get("countryCode"), "tor": d.get("isTor")}
    if d.get("isWhitelisted"):
        return S(name, "key", "clean", "IP en la lista blanca de AbuseIPDB", 0, det)
    if score >= 25:
        return S(name, "key", "flagged", f"confianza de abuso {score}% ({d.get('totalReports')} reportes en 90 días)",
                 int(score * 0.6), det)
    return S(name, "key", "clean", f"confianza de abuso {score}% ({d.get('totalReports')} reportes en 90 días)", 0, det)


def _abusech(name: str, url: str, kind: str, ind: str, post: Optional[Dict[str, str]] = None,
             body: Optional[Dict[str, Any]] = None):
    key = os.environ.get("ABUSECH_API_KEY")
    if not key:
        return None, _skipped(name, "ABUSECH_API_KEY")
    r = http_post(url, data=post, json_body=body, headers={"Auth-Key": key}, timeout=(6, 20))
    if r.status in (401, 403):
        return None, S(name, "key", "error", "clave de abuse.ch inválida")
    j = _jload(r) if r.status == 200 else None
    if j is None:
        return None, S(name, "key", "error", f"sin respuesta (HTTP {r.status or r.error})")
    return j, None


def src_urlhaus(kind: str, ind: str, opts: ThreatOpts) -> Optional[Dict[str, Any]]:
    name = "URLhaus (abuse.ch)"
    if kind == "hash" and len(ind) == 40:
        return None
    if kind == "url":
        j, err = _abusech(name, "https://urlhaus-api.abuse.ch/v1/url/", kind, ind, post={"url": ind})
    elif kind == "hash":
        j, err = _abusech(name, "https://urlhaus-api.abuse.ch/v1/payload/", kind, ind,
                          post={"md5_hash" if len(ind) == 32 else "sha256_hash": ind})
    else:
        j, err = _abusech(name, "https://urlhaus-api.abuse.ch/v1/host/", kind, ind, post={"host": ind})
    if err:
        return err
    q = (j or {}).get("query_status")
    if q in ("no_results", "hash_not_found", "invalid_host"):
        return S(name, "key", "clean", "no figura en URLhaus")
    if q != "ok":
        return S(name, "key", "unknown", f"respuesta de URLhaus: {q}")
    if kind == "url":
        online = j.get("url_status") == "online"
        return S(name, "key", "flagged", f"URL de distribución de malware ({'ACTIVA' if online else 'inactiva'}): "
                 f"{j.get('threat')}", 55 if online else 35, {"estado": j.get("url_status"), "etiquetas": j.get("tags"),
                                                              "alta": j.get("date_added")})
    if kind == "hash":
        return S(name, "key", "flagged", f"archivo malicioso conocido: {j.get('signature') or j.get('file_type')}", 55,
                 {"tipo": j.get("file_type"), "primera_vez": j.get("firstseen")})
    n, on = int(j.get("url_count", 0) or 0), int(j.get("urls_online", 0) or 0)
    if n:
        return S(name, "key", "flagged", f"{n} URLs de malware asociadas a este host ({on} activas)", 50 if on else 30)
    return S(name, "key", "clean", "sin URLs de malware asociadas")


def src_threatfox(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "ThreatFox (abuse.ch)"
    j, err = _abusech(name, "https://threatfox-api.abuse.ch/api/v1/", kind, ind,
                      body={"query": "search_ioc", "search_term": ind, "exact_match": True})
    if err:
        return err
    if (j or {}).get("query_status") != "ok":
        return S(name, "key", "clean", "no figura como IOC en ThreatFox")
    data = j.get("data") or []
    fam = sorted({str(d.get("malware_printable")) for d in data if isinstance(d, dict)})[:5]
    conf = max([int(d.get("confidence_level", 0) or 0) for d in data if isinstance(d, dict)] or [0])
    return S(name, "key", "flagged", f"IOC de malware conocido ({', '.join(fam)}), confianza {conf}%",
             55 if conf >= 50 else 35, {"familias": fam, "confianza": conf})


def src_malwarebazaar(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "MalwareBazaar (abuse.ch)"
    j, err = _abusech(name, "https://mb-api.abuse.ch/api/v1/", kind, ind, post={"query": "get_info", "hash": ind})
    if err:
        return err
    if (j or {}).get("query_status") != "ok":
        return S(name, "key", "clean", "no figura en MalwareBazaar")
    d = (j.get("data") or [{}])[0]
    return S(name, "key", "flagged", f"muestra de malware conocida: {d.get('signature') or d.get('file_type')}", 55,
             {"nombre": d.get("file_name"), "etiquetas": d.get("tags"), "primera_vez": d.get("first_seen")})


# ---------- Fuentes con clave OPCIONAL (se intenta sin ella) ----------
def src_greynoise(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "GreyNoise (comunidad)"
    key = os.environ.get("GREYNOISE_API_KEY")
    r = http_get(f"https://api.greynoise.io/v3/community/{quote(ind)}", timeout=(5, 12), headers={"key": key} if key else None)
    if r.status in (401, 403, 429):
        return S(name, "key?", "skipped", "requiere clave gratuita o límite alcanzado (GREYNOISE_API_KEY)",
                 hint=KEY_INFO["GREYNOISE_API_KEY"][1])
    if r.status == 404:
        return S(name, "key?", "clean", "no observada escaneando Internet ni en la lista de servicios conocidos")
    j = _jload(r) if r.status == 200 else None
    if j is None:
        return S(name, "key?", "unknown", "sin respuesta")
    cls = j.get("classification")
    det = {"clasificacion": cls, "noise": j.get("noise"), "riot": j.get("riot"), "nombre": j.get("name"),
           "visto": j.get("last_seen"), "enlace": j.get("link")}
    if cls == "malicious":
        return S(name, "key?", "flagged", "clasificada como MALICIOSA (escaneo masivo hostil)", 35, det)
    if j.get("riot") or cls == "benign":
        return S(name, "key?", "clean", f"servicio legítimo conocido ({j.get('name') or 'benigno'})", 0, det)
    return S(name, "key?", "clean" if not j.get("noise") else "unknown",
             "observada escaneando Internet (sin clasificar)" if j.get("noise") else "sin actividad relevante", 5 if j.get("noise") else 0, det)


def src_otx(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "AlienVault OTX"
    key = os.environ.get("OTX_API_KEY")
    itype = {"ip": "IPv6" if ":" in ind else "IPv4", "domain": "domain", "hash": "file"}[kind]
    r = http_get(f"https://otx.alienvault.com/api/v1/indicators/{itype}/{quote(ind, safe='')}/general", timeout=(5, 15),
                 headers={"X-OTX-API-KEY": key} if key else None)
    if r.status in (401, 403):
        return S(name, "key?", "skipped", "requiere clave gratuita (OTX_API_KEY)", hint=KEY_INFO["OTX_API_KEY"][1])
    j = _jload(r) if r.status == 200 else None
    if j is None:
        return S(name, "key?", "unknown", f"sin respuesta (HTTP {r.status or r.error})")
    pi = j.get("pulse_info") or {}
    n = int(pi.get("count", 0) or 0)
    names = [str(p.get("name"))[:80] for p in (pi.get("pulses") or [])[:5] if isinstance(p, dict)]
    if n:
        return S(name, "key?", "flagged", f"mencionado en {n} pulso(s) de inteligencia (pueden ser meramente informativos)",
                 min(20, 4 * n), {"pulsos": names})
    return S(name, "key?", "clean", "sin pulsos de inteligencia asociados")


# ---------- Fuentes SIN clave ----------
def src_url_heuristics(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "Heurística local de URL"
    u = urlparse(ind)
    host = (u.hostname or "").lower()
    pts: List[Tuple[int, str]] = []
    if "@" in u.netloc:
        pts.append((15, "contiene 'usuario@' antes del host (truco clásico para disfrazar el destino real)"))
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}|\d{6,}|0x[0-9a-f]+", host):
        pts.append((10, "el host es una IP en lugar de un dominio"))
    if host.startswith("xn--") or ".xn--" in host or _scripts(host):
        pts.append((12, "dominio con caracteres internacionales (posible homógrafo)"))
    brand = lookalike_brand(host) if host else None
    if brand:
        pts.append((10, f"el dominio parece imitar a '{brand}'"))
    if host in SHORTENERS or registered_domain(host) in SHORTENERS:
        pts.append((5, "acortador de enlaces: oculta el destino"))
    if host.rsplit(".", 1)[-1] in RISKY_TLDS:
        pts.append((4, f"TLD .{host.rsplit('.', 1)[-1]} muy usado en abuso (señal débil)"))
    if len(host.split(".")) >= 5:
        pts.append((4, "muchos subdominios encadenados"))
    if u.port and u.port not in (80, 443):
        pts.append((4, f"puerto no estándar ({u.port})"))
    path = u.path.lower()
    if path.endswith(EXEC_EXT):
        pts.append((8, "la URL apunta a un archivo ejecutable o de script"))
    if u.scheme == "http" and any(w in path or w in host for w in LOGIN_WORDS):
        pts.append((5, "página tipo login/verificación sin cifrado (http)"))
    if len(ind) > 150:
        pts.append((3, "URL muy larga"))
    total = min(30, sum(p for p, _ in pts))
    texts = [t for _, t in pts]
    if total >= 8:
        return S(name, "local", "flagged", f"{len(texts)} señal(es) estructural(es): " + "; ".join(texts[:3]), total,
                 {"señales": texts})
    return S(name, "local", "clean", ("señales débiles: " + "; ".join(texts)) if texts else "sin rarezas estructurales", total, {"señales": texts})


def _openphish_feed() -> Optional[List[str]]:
    lst = cache.get("openphish_feed")
    if lst is None:
        r = http_get("https://openphish.com/feed.txt", timeout=(6, 20), max_bytes=5_000_000)
        if r.status != 200:
            return None
        lst = [x.strip() for x in r.text.splitlines() if x.strip().lower().startswith("http")]
        cache.set("openphish_feed", lst, 3600)
    return lst


def src_openphish(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "OpenPhish (feed público)"
    feed = _openphish_feed()
    if feed is None:
        return S(name, "keyless", "error", "no se pudo descargar el feed")
    host = (urlparse(ind).hostname if kind == "url" else ind) or ""
    norm = lambda x: x.strip().lower().rstrip("/")  # noqa: E731
    if kind == "url" and any(norm(f) == norm(ind) for f in feed):
        return S(name, "keyless", "flagged", "la URL figura en el feed de phishing activo", 55)
    if host.lower() in {(urlparse(f).hostname or "").lower() for f in feed}:
        return S(name, "keyless", "flagged", "otra URL del mismo host figura en el feed de phishing activo", 35)
    return S(name, "keyless", "clean", f"no figura entre las {len(feed)} URLs de phishing del feed (comparación local)")


def resolve_via(host: str, ns: str) -> Tuple[str, List[str]]:
    r = dns.resolver.Resolver(configure=False)
    r.nameservers, r.timeout, r.lifetime = [ns], 3, 5
    try:
        return "ok", [str(a) for a in r.resolve(host, "A")]
    except dns.resolver.NXDOMAIN:
        return "nxdomain", []
    except dns.resolver.NoAnswer:
        return "noanswer", []
    except Exception:
        return "error", []


def src_dns_filters(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "Filtros DNS anti-malware (Quad9, Cloudflare)"
    if not HAS_DNS:
        return S(name, "keyless", "skipped", "falta dnspython")
    host = (urlparse(ind).hostname if kind == "url" else ind) or ""
    base = resolve_via(host, "1.1.1.1")
    if base[0] != "ok":
        return S(name, "keyless", "unknown", "el dominio no resuelve con un resolvedor normal")
    hits = []
    if resolve_via(host, "9.9.9.9")[0] == "nxdomain":
        hits.append("Quad9")
    cf = resolve_via(host, "1.1.1.2")
    if cf[0] == "ok" and cf[1] and set(cf[1]) <= {"0.0.0.0"}:
        hits.append("Cloudflare Security")
    if hits:
        return S(name, "keyless", "flagged", f"bloqueado como amenaza por: {', '.join(hits)}", min(40, 25 * len(hits)),
                 {"bloqueado_por": hits})
    return S(name, "keyless", "clean", "ningún filtro lo bloquea")


def src_domain_age(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "Edad del dominio (RDAP)"
    host = (urlparse(ind).hostname if kind == "url" else ind) or ""
    if re.fullmatch(r"[\d.]+|[0-9a-f:]+", host or "x"):
        return S(name, "keyless", "unknown", "el host es una IP")
    rd = rdap_domain(registered_domain(host))
    age = days_since((rd.get("events") or {}).get("registration"))
    if age is None:
        return S(name, "keyless", "unknown", "sin fecha de registro disponible")
    if age < 30:
        return S(name, "keyless", "flagged", f"dominio registrado hace solo {age} días (muy habitual en campañas de phishing)",
                 15 if age < 7 else 10, {"dias": age})
    return S(name, "keyless", "clean", f"dominio registrado hace {age} días", 0, {"dias": age})


def src_urlscan(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "urlscan.io (escaneos públicos previos)"
    host = (urlparse(ind).hostname if kind == "url" else ind) or ""
    r = http_get(f"https://urlscan.io/api/v1/search/?q=domain:{quote(host)}&size=5", timeout=(5, 15))
    if r.status == 429:
        return S(name, "keyless", "error", "límite de consultas alcanzado")
    j = _jload(r) if r.status == 200 else None
    if j is None:
        return S(name, "keyless", "unknown", f"sin respuesta (HTTP {r.status or r.error})")
    res = j.get("results") or []
    items = [{"fecha": (x.get("task") or {}).get("time"), "informe": x.get("result"),
              "malicioso": ((x.get("verdicts") or {}).get("overall") or {}).get("malicious")} for x in res if isinstance(x, dict)]
    bad = [i for i in items if i["malicioso"]]
    if bad:
        return S(name, "keyless", "flagged", f"{len(bad)} de {len(items)} escaneos públicos recientes lo marcaron malicioso", 40,
                 {"escaneos": items})
    return S(name, "keyless", "clean" if items else "unknown",
             f"{len(items)} escaneos públicos previos (solo consulta, no se envía ningún escaneo)" if items else "sin escaneos públicos previos",
             0, {"escaneos": items})


def src_internetdb(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "Shodan InternetDB"
    r = http_get(f"https://internetdb.shodan.io/{quote(ind)}", timeout=(5, 12))
    if r.status == 404:
        return S(name, "keyless", "clean", "sin datos indexados para esta IP")
    j = _jload(r) if r.status == 200 else None
    if j is None:
        return S(name, "keyless", "unknown", f"sin respuesta (HTTP {r.status or r.error})")
    tags, vulns = j.get("tags") or [], j.get("vulns") or []
    pts = (30 if set(tags) & {"malware", "compromised"} else 0) + (10 if "scanner" in tags else 0) + min(10, 2 * len(vulns))
    det = {"puertos": j.get("ports"), "etiquetas": tags, "vulnerabilidades": vulns[:15], "hostnames": j.get("hostnames"),
           "software": (j.get("cpes") or [])[:10]}
    if pts >= 10:
        bits = [t for t in tags if t in ("malware", "compromised", "scanner")] + ([f"{len(vulns)} CVE conocidos"] if vulns else [])
        return S(name, "keyless", "flagged", "indexada con: " + ", ".join(bits), pts, det)
    return S(name, "keyless", "clean", f"{len(j.get('ports') or [])} puertos indexados, etiquetas: {', '.join(tags) or 'ninguna'}", pts, det)


def src_tor(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "Tor Project (nodos de salida)"
    v = is_tor_exit(ind)
    if v is None:
        return S(name, "keyless", "unknown", "no se pudo descargar la lista")
    if v:
        return S(name, "keyless", "flagged", "nodo de salida de Tor (anonimato; no implica malicia por sí solo)", 5)
    return S(name, "keyless", "clean", "no es un nodo de salida de Tor")


DNSBLS = [("Spamhaus ZEN", "zen.spamhaus.org"), ("SpamCop", "bl.spamcop.net"), ("DroneBL", "dnsbl.dronebl.org")]


def dnsbl_check(ip: str, zone: str) -> Tuple[str, List[str]]:
    q = ".".join(reversed(ip.split("."))) + "." + zone
    r = _resolver()
    try:
        codes = [str(a) for a in r.resolve(q, "A")]
    except dns.resolver.NXDOMAIN:
        return "clean", []
    except Exception:
        return "inconclusive", []
    if any(c.startswith("127.255.255.") for c in codes):
        return "inconclusive", codes   # consulta rechazada (resolvedor público)
    return "listed", codes


def src_dnsbl(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "Listas DNSBL (spam/abuso)"
    if not HAS_DNS:
        return S(name, "keyless", "skipped", "falta dnspython")
    if ":" in ind:
        return S(name, "keyless", "unknown", "solo se consultan IPv4")
    listed, inc = [], []
    for label, zone in DNSBLS:
        st, _ = dnsbl_check(ind, zone)
        (listed if st == "listed" else inc if st == "inconclusive" else []).append(label)
    if listed:
        return S(name, "keyless", "flagged", f"listada en: {', '.join(listed)}", min(30, 15 * len(listed)), {"listas": listed})
    if len(inc) == len(DNSBLS):
        return S(name, "keyless", "unknown", "las listas no respondieron (muchas bloquean resolvedores públicos)")
    return S(name, "keyless", "clean", f"no figura en {len(DNSBLS) - len(inc)} listas consultadas")


def src_circl(kind: str, ind: str, opts: ThreatOpts) -> Dict[str, Any]:
    name = "CIRCL hashlookup (ficheros conocidos)"
    t = HASH_LEN[len(ind)]
    r = http_get(f"https://hashlookup.circl.lu/lookup/{t}/{ind}", timeout=(5, 12))
    if r.status == 404:
        return S(name, "keyless", "unknown", "no figura en la base de ficheros conocidos (no implica que sea malicioso)")
    j = _jload(r) if r.status == 200 else None
    if j is None:
        return S(name, "keyless", "unknown", f"sin respuesta (HTTP {r.status or r.error})")
    return S(name, "keyless", "clean", f"archivo CONOCIDO en bases de ficheros legítimos: {j.get('FileName') or j.get('ProductName') or 'sin nombre'}",
             -30, {"conocido_legitimo": True, "origen": j.get("source"), "producto": j.get("ProductName")})


# (nombre, acceso, tipos, función, ¿recibe el indicador un tercero?)
THREAT_SOURCES: List[Tuple[str, str, set, Any, bool]] = [
    ("Heurística local de URL", "local", {"url"}, src_url_heuristics, False),
    ("OpenPhish (feed público)", "keyless", {"url", "domain"}, src_openphish, False),
    ("Filtros DNS anti-malware (Quad9, Cloudflare)", "keyless", {"url", "domain"}, src_dns_filters, True),
    ("Edad del dominio (RDAP)", "keyless", {"url", "domain"}, src_domain_age, True),
    ("urlscan.io (escaneos públicos previos)", "keyless", {"url", "domain"}, src_urlscan, True),
    ("Shodan InternetDB", "keyless", {"ip"}, src_internetdb, True),
    ("Tor Project (nodos de salida)", "keyless", {"ip"}, src_tor, False),
    ("Listas DNSBL (spam/abuso)", "keyless", {"ip"}, src_dnsbl, True),
    ("CIRCL hashlookup (ficheros conocidos)", "keyless", {"hash"}, src_circl, True),
    ("GreyNoise (comunidad)", "key?", {"ip"}, src_greynoise, True),
    ("AlienVault OTX", "key?", {"ip", "domain", "hash"}, src_otx, True),
    ("VirusTotal", "key", {"url", "domain", "ip", "hash"}, src_virustotal, True),
    ("Google Safe Browsing", "key", {"url", "domain"}, src_gsb, True),
    ("URLhaus (abuse.ch)", "key", {"url", "domain", "ip", "hash"}, src_urlhaus, True),
    ("ThreatFox (abuse.ch)", "key", {"url", "domain", "ip", "hash"}, src_threatfox, True),
    ("MalwareBazaar (abuse.ch)", "key", {"hash"}, src_malwarebazaar, True),
    ("AbuseIPDB", "key", {"ip"}, src_abuseipdb, True),
]
_KEY_FOR = {"VirusTotal": "VT_API_KEY", "Google Safe Browsing": "GSB_API_KEY", "URLhaus (abuse.ch)": "ABUSECH_API_KEY",
            "ThreatFox (abuse.ch)": "ABUSECH_API_KEY", "MalwareBazaar (abuse.ch)": "ABUSECH_API_KEY",
            "AbuseIPDB": "ABUSEIPDB_API_KEY"}


def threat_aggregate(results: List[Dict[str, Any]]) -> Tuple[int, str]:
    score = max(0, min(100, sum(r["points"] for r in results if r["state"] in ("flagged", "clean"))))
    flagged = [r for r in results if r["state"] == "flagged"]
    indep = [r for r in flagged if r["source"] not in WEAK_SOURCES]
    vt = next((r for r in flagged if r["source"] == "VirusTotal"), None)
    strong = bool(vt and (vt["details"].get("stats") or {}).get("malicious", 0) >= 5) or any(
        r["source"] in ("Google Safe Browsing", "URLhaus (abuse.ch)", "ThreatFox (abuse.ch)", "MalwareBazaar (abuse.ch)")
        for r in flagged)
    known = any(r["state"] == "clean" and r["details"].get("conocido_legitimo") for r in results)
    if strong or (len(indep) >= 2 and score >= 40):
        return score, "PELIGROSO"
    if score >= 25:
        return score, "SOSPECHOSO"
    if known and not flagged:
        return score, "CONOCIDO (legítimo)"
    return score, "BAJO" if score >= 10 else "SIN SEÑALES"


def run_threat(target: str, opts: Optional[ThreatOpts] = None) -> Dict[str, Any]:
    opts = opts or ThreatOpts()
    kind, ind = threat_kind(target)
    shown = defang(target.strip())[:200]
    if kind is None:
        return {"type": "threat", "target": shown, "error": "No reconozco el objetivo: usa una URL (http/https), IP, dominio, hash MD5/SHA1/SHA256 o la ruta de un archivo"}
    file_info = None
    if kind == "file":
        try:
            file_info = hash_file(ind)
        except (OSError, ValueError) as e:
            return {"type": "threat", "target": shown, "error": f"No se pudo leer el archivo: {e}"}
        kind, ind = "hash", file_info["sha256"]
    if kind == "url":
        u = urlparse(ind)
        if not u.hostname or len(ind) > 2048:
            return {"type": "threat", "target": shown, "error": "URL inválida o demasiado larga"}
        if opts.strip_query and (u.query or u.fragment):
            ind = urlunparse((u.scheme, u.netloc, u.path, u.params, "", ""))
    if opts.local_only and kind != "url":
        return {"type": "threat", "target": shown, "error": "--local-only solo aplica a URLs (para el resto hace falta consultar servicios externos)"}
    if opts.submit and kind == "url" and not opts.yes:
        if sys.stdin.isatty():
            print(f"{C.YELLOW}⚠️  --submit: VirusTotal VISITARÁ la URL y el análisis será visible para su comunidad.{C.RESET}")
            opts.submit = input("¿Continuar? [s/N]: ").strip().lower() == "s"
        else:
            opts.submit = False
    key = hashlib.sha256(_canon([kind, ind, sorted(k for k in KEY_INFO if os.environ.get(k)), opts.local_only,
                                 opts.keyless]).encode()).hexdigest()[:24]
    cached = cache.get(f"threat_v1_{key}") if not opts.submit else None
    if cached:
        return cached
    todo = [s for s in THREAT_SOURCES if kind in s[2]]
    results: List[Dict[str, Any]] = []
    runnable = []
    for name, access, _, fn, external in todo:
        if opts.local_only and external:
            continue
        if opts.keyless and access == "key":
            results.append(S(name, access, "skipped", "omitido por --keyless"))
            continue
        runnable.append((name, access, fn))

    def call(item: Tuple[str, str, Any]) -> Optional[Dict[str, Any]]:
        name, access, fn = item
        try:
            return fn(kind, ind, opts)
        except Exception as e:  # una fuente caída nunca debe tumbar el análisis
            return S(name, access, "error", f"fallo inesperado ({type(e).__name__})")

    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        results += [r for r in ex.map(call, runnable) if r]
    results = [sanitize_obj(r) for r in results]
    results.sort(key=lambda r: (_STATE_ORDER.get(r["state"], 9), r["source"]))
    score, level = threat_aggregate(results)
    sent = [r["source"] for r in results if r["state"] in ("flagged", "clean", "unknown", "error")
            and any(s[0] == r["source"] and s[4] for s in THREAT_SOURCES)]
    o: List[Dict[str, str]] = []
    for r in results:
        if r["state"] == "flagged":
            o.append(obs("bad" if r["points"] >= 30 else "warn", f"{r['source']}: {r['summary']}"))
    clean = [r["source"] for r in results if r["state"] == "clean"]
    if clean:
        o.append(obs("ok", f"Sin hallazgos en {len(clean)} fuente(s): {', '.join(clean)}"))
    skipped = [r for r in results if r["state"] == "skipped" and "clave" in r["summary"]]
    if skipped:
        o.append(obs("info", "Más cobertura gratis con tu propia clave: " + "; ".join(
            f"{r['source']} → {_KEY_FOR.get(r['source'], '')}".strip(" →") for r in skipped)))
    if kind == "url" and urlparse(ind).query and not opts.strip_query and not opts.local_only:
        o.append(obs("warn", "La URL lleva parámetros (¿tokens o datos personales?) y se envió tal cual a las fuentes externas. "
                             "Usa --strip-query o --local-only la próxima vez."))
    if sent:
        o.append(obs("info", f"Indicador consultado en: {', '.join(sent)}. LYRA no visita la URL ni sube archivos."))
    o.append(obs("info", "Que ninguna fuente lo marque NO garantiza que sea seguro; un solo motor que marca (1-2 de ~70) suele ser un falso positivo."))
    data: Dict[str, Any] = {"kind": kind, "indicator": defang(ind), "score": score, "level": level, "sources": results}
    if file_info:
        data["file"] = file_info
    res = {"type": "threat", "target": shown if not file_info else file_info["name"], "timestamp": now(),
           "data": data, "observations": o}
    if not opts.submit:
        cache.set(f"threat_v1_{key}", res, 3600)
    return res


def render_threat(r: Dict[str, Any]) -> str:
    d = r["data"]
    col = {"PELIGROSO": C.RED, "SOSPECHOSO": C.ORANGE, "BAJO": C.YELLOW}.get(d["level"], C.GREEN)
    sc = d["score"]
    bar = "█" * (sc // 5) + "░" * (20 - sc // 5)
    o = [hdr("🦠 ANÁLISIS DE AMENAZAS"), kv("Objetivo", f"{d['indicator']}  ({d['kind']})"),
         f"\n{C.CYAN}Veredicto: {col}{C.BOLD}{d['level']}{C.RESET}  {col}{bar} {sc}/100{C.RESET}"]
    if d.get("file"):
        f = d["file"]
        o += [kv("Archivo", f"{f['name']} ({f['size']} bytes) · calculado en local, NO subido"),
              kv("SHA-256", f["sha256"])]
    o.append(sec("Fuentes"))
    icon = {"flagged": "🔴", "clean": "🟢", "unknown": "⚪", "error": "⚠️ ", "skipped": "⏭️ "}
    acc = {"keyless": "🔓", "local": "🏠", "key": "🔑", "key?": "🔑?"}
    for s in d["sources"]:
        c = C.RED if s["state"] == "flagged" else C.GRAY if s["state"] in ("skipped", "unknown") else C.WHITE
        o.append(f"{c}  {icon.get(s['state'], '•')} {s['source']} {acc.get(s['access'], '')}{C.RESET}")
        o.append(f"{C.GRAY}       {s['summary']}{C.RESET}")
        det = s["details"]
        for e in (det.get("engines") or [])[:8]:
            o.append(f"{C.GRAY}         · {e}{C.RESET}")
        if det.get("link"):
            o.append(f"{C.GRAY}         ↗ {det['link']}{C.RESET}")
        if s["state"] == "skipped" and s.get("hint"):
            o.append(f"{C.GRAY}         clave gratuita: {s['hint']}{C.RESET}")
    o.append(f"\n{C.GRAY}🔓 sin clave · 🏠 local · 🔑 con tu clave gratuita · 🔑? clave opcional{C.RESET}")
    return "\n".join(o) + C.RESET


def redact_urls(o: Any) -> Any:
    if isinstance(o, str):
        return re.sub(r"((?:hxxp|http)s?://[^\s?#\"']+)[?#][^\s\"']*", r"\1?…", o)
    if isinstance(o, dict):
        return {k: redact_urls(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [redact_urls(v) for v in o]
    return o


def cmd_scan(args: argparse.Namespace, targets: List[str]) -> int:
    opts = opts_from_args(args)
    results = []
    for t in targets:
        k, ind = threat_kind(t)
        if not getattr(args, "no_log", False):
            audit(f"scan:{k or '?'}", (urlparse(ind).hostname or "") if k == "url" else (os.path.basename(ind) if k == "file" else ind))
        print(f"{C.GRAY}Analizando {defang(t)[:80]}...{C.RESET}", file=sys.stderr)
        results.append(run_threat(t, ThreatOpts(**vars(opts))))
    emit(results, args)
    return 1 if any("error" in r for r in results) else 0


# ==========================================================
# MENÚ INTERACTIVO
# ==========================================================
def default_args(**kw: Any) -> argparse.Namespace:
    base = dict(json=False, output=None, no_log=False, engine="lyra", category=None, threads=20,
                top_sites=500, tool_timeout=900, region=None, fast=False, pivot=False, breaches=False, plain=False,
                purpose=None, redact=False, graph=None)
    base.update(kw)
    return argparse.Namespace(**base)


def banner() -> None:
    mg = "✅" if tracker.maigret else "❌"
    sh = "✅" if tracker.sherlock else "❌"
    hb = "✅" if os.environ.get("HIBP_API_KEY") else "➖"
    sd = "✅" if os.environ.get("SHODAN_API_KEY") else "➖"
    vt = "✅" if os.environ.get("VT_API_KEY") else "➖"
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
      {mg} Maigret   {sh} Sherlock   {hb} HIBP   {sd} Shodan   {vt} VirusTotal{C.RESET}
{C.GRAY}      Sin login · sin mensajes · sin sondeo SMTP · informes HTML/MD{C.RESET}
{C.CYAN}      🕸️ grafo con confianza · 🛡️ auditoría · 🔏 casos sellados · 👁️ watch{C.RESET}""")


def interactive() -> None:
    items = [("1", "📱 Teléfono", "phone"), ("2", "📧 Email", "email"),
             ("3", "📧 Email + brechas (HIBP, solo tu email o con permiso)", "email_b"),
             ("4", "🌐 Dominio", "domain"), ("5", "📡 IP", "ip"),
             ("6", "👤 Username (LYRA)", "user_lyra"), ("7", "⚡ Username (Maigret)", "user_maigret"),
             ("8", "⚡ Username (Sherlock)", "user_sherlock"), ("9", "🧩 Variantes de un nombre", "variants"),
             ("10", "🤖 Automático", "auto"), ("11", "🔎 Dorks", "dorks"), ("12", "🩺 Diagnóstico", "doctor"),
             ("13", "🕘 Historial", "history"), ("14", "🔧 Instalar Maigret/Sherlock", "install"),
             ("15", "🧹 Limpiar caché", "cache"),
             ("16", "🕸️  Correlación con grafo (confianza)", "correlate"),
             ("17", "🛡️  Auditoría de MI exposición", "exposure"),
             ("18", "📁 Casos sellados y watch (ayuda)", "cases"),
             ("19", "📨 Analizar cabeceras de un email (local)", "headers"),
             ("20", "🦠 Analizar URL/IP/dominio/hash (VirusTotal y más)", "scan"),
             ("0", "🚪 Salir", "exit")]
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
            elif action == "correlate":
                tg = [x.strip() for x in input(f"{C.WHITE}Objetivos separados por coma (email, @usuario, dominio...): {C.RESET}").split(",") if x.strip()]
                if tg:
                    a = default_args()
                    a.output = input("Guardar grafo (ej. grafo.html) o Enter: ").strip() or None
                    a.redact = input("¿Enmascarar datos personales? [s/N]: ").strip().lower() == "s"
                    cmd_correlate(a, tg)
            elif action == "exposure":
                lst = lambda q: [x.strip() for x in input(q).split(",") if x.strip()]
                a = default_args()
                a.email, a.user = lst("Tus emails (coma): "), lst("Tus usernames (coma): ")
                a.domain, a.phone, a.ip = lst("Tus dominios (coma): "), lst("Tus teléfonos (coma): "), []
                a.output = input("Guardar informe (ej. exposicion.html) o Enter: ").strip() or None
                cmd_exposure(a)
            elif action == "headers":
                a = default_args()
                a.file = input("Ruta del archivo .eml/.txt (Enter para pegar las cabeceras): ").strip() or None
                a.enrich = input("¿Consultar DNS públicos del remitente? [s/N]: ").strip().lower() == "s"
                a.redact = input("¿Enmascarar emails e IPs en la salida? [s/N]: ").strip().lower() == "s"
                cmd_headers(a)
            elif action == "scan":
                tg = [x.strip() for x in input("URL, IP, dominio, hash o ruta de archivo (coma para varios): ").split(",") if x.strip()]
                if tg:
                    a = default_args()
                    a.local_only = input("¿Solo análisis local, sin enviar la URL a terceros? [s/N]: ").strip().lower() == "s"
                    if not a.local_only:
                        a.strip_query = input("¿Quitar ?parámetros de la URL antes de consultar? [S/n]: ").strip().lower() != "n"
                    a.output = input("Guardar informe (ej. amenaza.html) o Enter: ").strip() or None
                    cmd_scan(a, tg)
            elif action == "cases":
                print(f"{C.CYAN}Los casos se gestionan por línea de comandos:{C.RESET}\n"
                      "  python lyra_pro.py case new MICASO --purpose authorized\n"
                      "  python lyra_pro.py case add MICASO ejemplo.com\n"
                      "  python lyra_pro.py case verify MICASO\n"
                      "  python lyra_pro.py case graph MICASO -o grafo.html\n"
                      "  python lyra_pro.py case report MICASO -o informe.html --redact\n"
                      "  python lyra_pro.py watch MICASO --every 60")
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
    common.add_argument("--purpose", choices=list(PURPOSES), help="finalidad declarada (obligatoria en correlate/exposure/case new)")
    common.add_argument("--redact", action="store_true", help="enmascarar emails, teléfonos y usernames en la salida")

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
    co = sub.add_parser("correlate", parents=[common], help="correlacionar objetivos en un grafo con nivel de confianza")
    co.add_argument("target", nargs="*", help="emails, @usernames, dominios, IPs o teléfonos")
    co.add_argument("--threads", type=int, default=20)
    ex = sub.add_parser("exposure", parents=[common], help="auditoría de TU exposición pública (datos propios o autorizados)")
    for opt in ("email", "user", "domain", "phone", "ip"):
        ex.add_argument(f"--{opt}", action="append", help=f"{opt} a auditar (repetible)")
    ex.add_argument("--graph", help="guardar además el grafo (.html)")
    cs = sub.add_parser("case", parents=[common], help="casos con evidencia sellada (hash encadenado)")
    cs.add_argument("action", choices=["new", "add", "list", "show", "verify", "graph", "report", "purge", "delete"])
    cs.add_argument("name", nargs="?")
    cs.add_argument("target", nargs="?")
    cs.add_argument("--ttl-days", type=int, default=90, help="caducidad del caso en días (0 = nunca)")
    cs.add_argument("--type", default="auto", choices=["auto", "email", "phone", "domain", "ip", "username", "threat"])
    cs.add_argument("--breaches", action="store_true")
    cs.add_argument("--yes", action="store_true", help="confirmar borrado")
    wt = sub.add_parser("watch", parents=[common], help="volver a ejecutar un caso y mostrar solo lo que cambió")
    wt.add_argument("name")
    wt.add_argument("--every", type=int, default=0, help="repetir cada N minutos (0 = una vez)")
    wt.add_argument("--breaches", action="store_true")
    hd = sub.add_parser("headers", parents=[common], help="analizar cabeceras de un email (local; no lee el cuerpo)")
    hd.add_argument("file", nargs="?", help="archivo .eml/.txt con las cabeceras, o '-' para stdin")
    hd.add_argument("--enrich", action="store_true", help="consultar DNS públicos del remitente y la red del origen")
    sc = sub.add_parser("scan", parents=[common], help="reputación/infección de URL, IP, dominio, hash o archivo (VirusTotal y más)")
    sc.add_argument("target", nargs="*", help="URL (http/https, admite hxxp://x[.]com), IP, dominio, hash o ruta de archivo")
    sc.add_argument("--local-only", action="store_true", help="solo análisis local: no envía la URL a ningún tercero")
    sc.add_argument("--keyless", action="store_true", help="no usar fuentes con clave aunque estén configuradas")
    sc.add_argument("--strip-query", action="store_true", help="quitar ?parámetros y #fragmento antes de consultar a terceros")
    sc.add_argument("--submit", action="store_true", help="pedir a VirusTotal un análisis nuevo de la URL (VT visitará la URL)")
    sc.add_argument("--yes", action="store_true", help="confirmar --submit sin preguntar")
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
        if args.cmd == "headers":
            return cmd_headers(args)
        if args.cmd == "scan":
            tg = list(args.target or [])
            if args.file:
                try:
                    tg += [ln.strip() for ln in Path(args.file).read_text(encoding="utf-8").splitlines()
                           if ln.strip() and not ln.startswith("#")]
                except OSError as e:
                    print(f"{C.RED}No se pudo leer {args.file}: {e}{C.RESET}", file=sys.stderr)
                    return 2
            if not tg:
                parser.error("indica una URL, IP, dominio, hash o archivo (o usa -f lista.txt)")
            return cmd_scan(args, tg)
        if args.cmd == "case":
            return cmd_case(args)
        if args.cmd == "watch":
            return cmd_watch(args)
        if args.cmd == "exposure":
            return cmd_exposure(args)
        if args.cmd == "correlate":
            tg = list(args.target or [])
            if args.file:
                try:
                    tg += [ln.strip() for ln in Path(args.file).read_text(encoding="utf-8").splitlines()
                           if ln.strip() and not ln.startswith("#")]
                except OSError as e:
                    print(f"{C.RED}No se pudo leer {args.file}: {e}{C.RESET}", file=sys.stderr)
                    return 2
            if not tg:
                parser.error("indica al menos un objetivo o usa -f archivo.txt")
            return cmd_correlate(args, tg)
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
