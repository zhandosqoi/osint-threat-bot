"""Проверки индикаторов по открытым базам угроз.

Каждая проверка возвращает SourceResult. Бот никогда не открывает саму проверяемую
ссылку и не запускает файлы: он только спрашивает базы репутации.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

from .detect import defang


CLEAN, SUSPICIOUS, MALICIOUS = 0, 1, 2


@dataclass
class SourceResult:
    name: str
    level: int | None = None  # None — только информация, без оценки
    lines: list[str] = field(default_factory=list)
    skipped: str | None = None  # причина пропуска (нет ключа, лимит)
    error: str | None = None
    link: str | None = None


class RateLimiter:
    """Не больше `calls` запросов за `period` секунд (для бесплатного VirusTotal: 4 в минуту)."""

    def __init__(self, calls: int, period: float):
        self.calls, self.period = calls, period
        self.stamps: deque[float] = deque()

    def try_acquire(self) -> bool:
        now = time.monotonic()
        while self.stamps and now - self.stamps[0] > self.period:
            self.stamps.popleft()
        if len(self.stamps) >= self.calls:
            return False
        self.stamps.append(now)
        return True


async def _safe(name: str, coro) -> SourceResult:
    try:
        return await coro
    except httpx.TimeoutException:
        return SourceResult(name, error="не ответил вовремя")
    except httpx.HTTPError as e:
        return SourceResult(name, error=f"ошибка сети ({type(e).__name__})")
    except (ValueError, KeyError, TypeError) as e:
        return SourceResult(name, error=f"непонятный ответ ({type(e).__name__})")


def _age_days(iso: str) -> int | None:
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).days


# ---------------------------------------------------------------- IP


async def ip_api(client: httpx.AsyncClient, ip: str) -> SourceResult:
    r = await client.get(
        f"http://ip-api.com/json/{ip}",
        params={"fields": "status,message,country,city,isp,org,as,proxy,hosting,mobile"},
    )
    r.raise_for_status()
    d = r.json()
    res = SourceResult("Геолокация (ip-api)")
    if d.get("status") != "success":
        res.error = d.get("message", "нет данных")
        return res
    res.lines.append(f"Место: {d.get('country', '?')}, {d.get('city', '?')}")
    res.lines.append(f"Провайдер: {d.get('isp') or d.get('org') or '?'}")
    if d.get("as"):
        res.lines.append(f"AS: {d['as']}")
    flags = [n for k, n in (("proxy", "прокси/VPN/Tor"), ("hosting", "хостинг"), ("mobile", "мобильная сеть")) if d.get(k)]
    if flags:
        res.lines.append("Признаки: " + ", ".join(flags))
    if d.get("proxy"):
        res.level = SUSPICIOUS
    return res


async def shodan_internetdb(client: httpx.AsyncClient, ip: str) -> SourceResult:
    res = SourceResult("Shodan InternetDB", link=f"https://www.shodan.io/host/{ip}")
    r = await client.get(f"https://internetdb.shodan.io/{ip}")
    if r.status_code == 404:
        res.lines.append("Открытых портов не замечено")
        return res
    r.raise_for_status()
    d = r.json()
    ports = d.get("ports") or []
    vulns = d.get("vulns") or []
    tags = d.get("tags") or []
    res.lines.append("Открытые порты: " + (", ".join(map(str, ports[:15])) if ports else "нет"))
    if d.get("hostnames"):
        res.lines.append("Имена: " + ", ".join(d["hostnames"][:5]))
    if tags:
        res.lines.append("Метки: " + ", ".join(tags))
    if vulns:
        more = f" и ещё {len(vulns) - 8}" if len(vulns) > 8 else ""
        res.lines.append(f"Уязвимости (CVE): {', '.join(vulns[:8])}{more}")
        res.level = SUSPICIOUS
    if any(t in ("malware", "c2", "compromised") for t in tags):
        res.level = MALICIOUS
    return res


async def greynoise(client: httpx.AsyncClient, ip: str) -> SourceResult:
    res = SourceResult("GreyNoise", link=f"https://viz.greynoise.io/ip/{ip}")
    r = await client.get(f"https://api.greynoise.io/v3/community/{ip}")
    if r.status_code == 404:
        res.lines.append("Массового сканирования с этого IP не замечено")
        return res
    if r.status_code == 429:
        res.skipped = "дневной лимит"
        return res
    r.raise_for_status()
    d = r.json()
    cls = d.get("classification", "unknown")
    names = {"malicious": "вредоносный", "benign": "безопасный", "unknown": "неизвестно"}
    res.lines.append(f"Класс: {names.get(cls, cls)}")
    if d.get("name") and d["name"] != "unknown":
        res.lines.append(f"Кто это: {d['name']}")
    if d.get("noise"):
        res.lines.append("Сканирует интернет (шум)")
    if d.get("riot"):
        res.lines.append("Известный сервис (RIOT)")
    if d.get("last_seen"):
        res.lines.append(f"Последний раз: {d['last_seen']}")
    res.level = {"malicious": MALICIOUS, "benign": CLEAN}.get(cls, SUSPICIOUS if d.get("noise") else None)
    return res


async def abuseipdb(client: httpx.AsyncClient, ip: str, key: str | None) -> SourceResult:
    res = SourceResult("AbuseIPDB", link=f"https://www.abuseipdb.com/check/{ip}")
    if not key:
        res.skipped = "нет ключа"
        return res
    r = await client.get(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": ip, "maxAgeInDays": 90},
        headers={"Key": key, "Accept": "application/json"},
    )
    r.raise_for_status()
    d = r.json()["data"]
    score = int(d.get("abuseConfidenceScore", 0))
    res.lines.append(f"Рейтинг злоупотреблений: {score}%")
    res.lines.append(f"Жалоб за 90 дней: {d.get('totalReports', 0)}")
    if d.get("usageType"):
        res.lines.append(f"Тип: {d['usageType']}")
    if d.get("isTor"):
        res.lines.append("Выходной узел Tor")
    if d.get("lastReportedAt"):
        res.lines.append(f"Последняя жалоба: {d['lastReportedAt'][:10]}")
    res.level = MALICIOUS if score >= 50 else SUSPICIOUS if (score >= 10 or d.get("isTor")) else CLEAN
    return res


# ---------------------------------------------------------------- VirusTotal

VT_PATHS = {"ip": ("ip_addresses", "ip-address"), "domain": ("domains", "domain"),
            "url": ("urls", "url"), "hash": ("files", "file")}


def vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


async def virustotal(client: httpx.AsyncClient, kind: str, value: str, key: str | None,
                     limiter: RateLimiter | None = None) -> SourceResult:
    api, gui = VT_PATHS[kind]
    obj_id = vt_url_id(value) if kind == "url" else value
    gui_id = hashlib.sha256(value.encode()).hexdigest() if kind == "url" else value
    res = SourceResult("VirusTotal", link=f"https://www.virustotal.com/gui/{gui}/{gui_id}")
    if not key:
        res.skipped = "нет ключа"
        return res
    if limiter and not limiter.try_acquire():
        res.skipped = "лимит 4 запроса в минуту, повторите позже"
        return res
    r = await client.get(f"https://www.virustotal.com/api/v3/{api}/{obj_id}", headers={"x-apikey": key})
    if r.status_code == 404:
        res.lines.append("В базе нет (ещё никто не проверял)")
        return res
    if r.status_code == 429:
        res.skipped = "лимит запросов исчерпан"
        return res
    r.raise_for_status()
    a = r.json()["data"]["attributes"]
    st = a.get("last_analysis_stats", {})
    mal, sus = int(st.get("malicious", 0)), int(st.get("suspicious", 0))
    total = sum(int(v) for v in st.values()) or 0
    res.lines.append(f"Антивирусы: {mal} вредоносно, {sus} подозрительно из {total}")
    if kind == "hash":
        if a.get("meaningful_name"):
            res.lines.append(f"Имя файла: {a['meaningful_name']}")
        if a.get("type_description"):
            res.lines.append(f"Тип: {a['type_description']}")
        label = (a.get("popular_threat_classification") or {}).get("suggested_threat_label")
        if label:
            res.lines.append(f"Семейство: {label}")
    if kind in ("ip", "domain") and a.get("as_owner"):
        res.lines.append(f"Владелец AS: {a['as_owner']}")
    rep = a.get("reputation")
    if rep:
        res.lines.append(f"Репутация сообщества: {rep}")
    res.level = MALICIOUS if mal >= 3 else SUSPICIOUS if (mal or sus) else CLEAN
    return res


# ---------------------------------------------------------------- abuse.ch


async def threatfox(client: httpx.AsyncClient, kind: str, value: str, key: str | None) -> SourceResult:
    res = SourceResult("ThreatFox")
    if not key:
        res.skipped = "нет ключа"
        return res
    body = {"query": "search_hash", "hash": value} if kind == "hash" else {"query": "search_ioc", "search_term": value}
    r = await client.post("https://threatfox-api.abuse.ch/api/v1/", json=body, headers={"Auth-Key": key})
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") != "ok" or not isinstance(d.get("data"), list):
        res.lines.append("Индикатор не найден")
        res.level = CLEAN
        return res
    items = d["data"]
    res.level = MALICIOUS
    res.lines.append(f"Найдено записей: {len(items)}")
    for it in items[:3]:
        res.lines.append(
            f"{it.get('malware_printable', '?')} — {it.get('threat_type_desc') or it.get('threat_type', '?')}, "
            f"уверенность {it.get('confidence_level', '?')}%, с {str(it.get('first_seen', '?'))[:10]}"
        )
    return res


async def urlhaus(client: httpx.AsyncClient, kind: str, value: str, key: str | None) -> SourceResult:
    res = SourceResult("URLhaus")
    if not key:
        res.skipped = "нет ключа"
        return res
    base = "https://urlhaus-api.abuse.ch/v1/"
    if kind == "url":
        endpoint, data = "url/", {"url": value}
    elif kind == "hash":
        field_name = "sha256_hash" if len(value) == 64 else "md5_hash"
        if len(value) not in (32, 64):
            res.skipped = "SHA-1 не поддерживается"
            return res
        endpoint, data = "payload/", {field_name: value}
    else:
        endpoint, data = "host/", {"host": value}
    r = await client.post(base + endpoint, data=data, headers={"Auth-Key": key})
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") != "ok":
        res.lines.append("Не найдено среди ссылок с вредоносным ПО")
        res.level = CLEAN
        return res
    if kind == "url":
        res.lines.append(f"Статус ссылки: {d.get('url_status', '?')}, угроза: {d.get('threat', '?')}")
        if d.get("tags"):
            res.lines.append("Метки: " + ", ".join(d["tags"]))
        res.level = MALICIOUS
    elif kind == "hash":
        res.lines.append(f"Подпись: {d.get('signature') or '?'}, тип файла: {d.get('file_type', '?')}")
        res.lines.append(f"Ссылок, раздававших файл: {d.get('url_count', '?')}")
        res.level = MALICIOUS
    else:
        urls = d.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        res.lines.append(f"Вредоносных ссылок на этом хосте: {d.get('url_count', len(urls))}, сейчас активны: {online}")
        res.level = MALICIOUS if online else SUSPICIOUS
    if d.get("urlhaus_reference"):
        res.link = d["urlhaus_reference"]
    return res


async def malwarebazaar(client: httpx.AsyncClient, value: str, key: str | None) -> SourceResult:
    res = SourceResult("MalwareBazaar", link=f"https://bazaar.abuse.ch/browse.php?search=hash:{value}")
    if not key:
        res.skipped = "нет ключа"
        return res
    r = await client.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": value},
                          headers={"Auth-Key": key})
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") != "ok":
        res.lines.append("Образца нет в базе")
        res.level = CLEAN
        return res
    s = d["data"][0]
    res.level = MALICIOUS
    res.lines.append(f"Семейство: {s.get('signature') or '?'}")
    res.lines.append(f"Файл: {s.get('file_name', '?')} ({s.get('file_type', '?')})")
    res.lines.append(f"Впервые замечен: {str(s.get('first_seen', '?'))[:10]}")
    if s.get("tags"):
        res.lines.append("Метки: " + ", ".join(s["tags"][:8]))
    return res


# ---------------------------------------------------------------- Домены


async def _doh(client: httpx.AsyncClient, name: str, rtype: str) -> list[str]:
    r = await client.get("https://dns.google/resolve", params={"name": name, "type": rtype})
    r.raise_for_status()
    return [a["data"] for a in r.json().get("Answer", []) if "data" in a]


async def dns_records(client: httpx.AsyncClient, domain: str, root: str) -> SourceResult:
    res = SourceResult("DNS")
    a, mx, ns, txt, dmarc = await asyncio.gather(
        _doh(client, domain, "A"), _doh(client, root, "MX"), _doh(client, root, "NS"),
        _doh(client, root, "TXT"), _doh(client, f"_dmarc.{root}", "TXT"),
    )
    res.lines.append("A: " + (", ".join(a[:5]) if a else "нет (домен не указывает на сервер)"))
    if ns:
        res.lines.append("NS: " + ", ".join(n.rstrip(".") for n in ns[:4]))
    res.lines.append("MX: " + (", ".join(m.split()[-1].rstrip(".") for m in mx[:3]) if mx else "нет"))
    spf = any("v=spf1" in t.lower() for t in txt)
    has_dmarc = any("v=dmarc1" in t.lower() for t in dmarc)
    res.lines.append(f"SPF: {'есть' if spf else 'нет'}, DMARC: {'есть' if has_dmarc else 'нет'}")
    if mx and not (spf and has_dmarc):
        res.lines.append("Почту с этого домена легче подделать (нет SPF или DMARC)")
    return res


async def rdap(client: httpx.AsyncClient, root: str) -> SourceResult:
    res = SourceResult("Регистрация (RDAP)")
    r = await client.get(f"https://rdap.org/domain/{root}", follow_redirects=True)
    if r.status_code == 404:
        res.lines.append("Для этой зоны данных RDAP нет (например, .kz) — смотрите whois")
        return res
    r.raise_for_status()
    d = r.json()
    events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
    reg = events.get("registration")
    if reg:
        days = _age_days(reg)
        res.lines.append(f"Зарегистрирован: {reg[:10]}" + (f" ({days} дн. назад)" if days is not None else ""))
        if days is not None and days < 30:
            res.lines.append("Домен совсем новый: так часто выглядят фишинговые сайты")
            res.level = SUSPICIOUS
    if events.get("expiration"):
        res.lines.append(f"Истекает: {events['expiration'][:10]}")
    for ent in d.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    res.lines.append(f"Регистратор: {item[3]}")
                    break
            break
    return res


async def crtsh_subdomains(client: httpx.AsyncClient, root: str, limit: int = 25) -> SourceResult:
    res = SourceResult("Поддомены из сертификатов (crt.sh)", link=f"https://crt.sh/?q=%25.{root}")
    r = await client.get("https://crt.sh/", params={"q": f"%.{root}", "output": "json"}, timeout=40)
    r.raise_for_status()
    names: set[str] = set()
    for row in r.json():
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().lstrip("*.")
            if n.endswith(root):
                names.add(n)
    res.lines.append(f"Найдено уникальных имён: {len(names)}")
    for n in sorted(names)[:limit]:
        res.lines.append(defang(n))
    if len(names) > limit:
        res.lines.append(f"…и ещё {len(names) - limit}")
    return res
