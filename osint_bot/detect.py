"""Определение типа индикатора (IP, домен, ссылка, хэш, почта) и обезвреживание ссылок."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
HEX_RE = re.compile(r"^[a-fA-F0-9]+$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$",
    re.IGNORECASE,
)
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
EMAIL_RE = re.compile(r"^[^@\s]+@([^@\s]+)$")

# Зоны второго уровня, где регистрируемый домен состоит из трёх частей
TWO_LEVEL_SUFFIXES = {
    "com.kz", "org.kz", "edu.kz", "gov.kz", "net.kz", "mil.kz",
    "com.ru", "org.ru", "net.ru", "co.uk", "org.uk", "ac.uk",
    "com.ua", "org.ua", "com.tr", "com.br", "com.au", "co.jp", "com.cn",
}


@dataclass(frozen=True)
class Indicator:
    kind: str  # ip, private_ip, domain, url, hash, email, unknown
    value: str
    hash_type: str | None = None
    host: str | None = None  # для url и email — домен или IP внутри


def refang(text: str) -> str:
    """Возвращает обезвреженный индикатор (hxxp, [.]) к обычному виду."""
    s = text.strip().strip("<>\"'`,;")
    s = re.sub(r"^hxxp", "http", s, flags=re.IGNORECASE)
    s = re.sub(r"^fxp", "ftp", s, flags=re.IGNORECASE)
    for a in ("[.]", "(.)", "{.}", "[dot]", "(dot)"):
        s = s.replace(a, ".")
    for a in ("[:]", "(:)"):
        s = s.replace(a, ":")
    for a in ("[at]", "(at)", "[@]"):
        s = s.replace(a, "@")
    s = s.replace("[://]", "://")
    return s.rstrip(".")


def defang(text: str) -> str:
    """Делает индикатор некликабельным, чтобы его нельзя было случайно открыть."""
    s = re.sub(r"^http", "hxxp", text, flags=re.IGNORECASE)
    s = s.replace("://", "[://]")
    return s.replace(".", "[.]")


def _ip(value: str) -> Indicator | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    kind = "ip" if ip.is_global else "private_ip"
    return Indicator(kind, str(ip))


def registrable_domain(host: str) -> str:
    """Грубо выделяет регистрируемый домен: mail.example.com.kz -> example.com.kz."""
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def detect(text: str) -> Indicator:
    s = refang(text)
    if not s:
        return Indicator("unknown", text)

    ip = _ip(s)
    if ip:
        return ip

    if len(s) in HASH_TYPES and HEX_RE.match(s):
        return Indicator("hash", s.lower(), hash_type=HASH_TYPES[len(s)])

    m = EMAIL_RE.match(s)
    if m and not SCHEME_RE.match(s):
        dom = m.group(1).lower()
        if DOMAIN_RE.match(dom):
            return Indicator("email", s, host=dom)

    url_candidate = s if SCHEME_RE.match(s) else None
    if url_candidate is None and "/" in s:
        url_candidate = "http://" + s
    if url_candidate:
        try:
            parts = urlsplit(url_candidate)
            host = (parts.hostname or "").lower()
        except ValueError:
            host = ""
        if host and (DOMAIN_RE.match(host) or _ip(host)):
            if parts.scheme.lower() not in ("http", "https"):
                return Indicator("unknown", text)
            return Indicator("url", url_candidate, host=host)
        return Indicator("unknown", text)

    if DOMAIN_RE.match(s):
        return Indicator("domain", s.lower())

    return Indicator("unknown", text)


def extract_many(text: str, limit: int = 5) -> list[Indicator]:
    """Ищет до `limit` индикаторов в сообщении (по одному на слово/строку)."""
    found: list[Indicator] = []
    seen: set[str] = set()
    for token in re.split(r"\s+", text.strip()):
        if not token:
            continue
        ind = detect(token)
        if ind.kind == "unknown" or ind.value in seen:
            continue
        seen.add(ind.value)
        found.append(ind)
        if len(found) >= limit:
            break
    return found
