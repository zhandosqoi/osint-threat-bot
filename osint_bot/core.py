"""Сборка отчёта: запускает нужные проверки параллельно и форматирует ответ для Telegram."""
from __future__ import annotations

import asyncio
import html
import os
import re
from dataclasses import dataclass, field

import httpx

from . import checks as c
from .detect import Indicator, defang, registrable_domain

VERDICT = {
    c.MALICIOUS: "🔴 Опасно",
    c.SUSPICIOUS: "🟡 Подозрительно",
    c.CLEAN: "🟢 Угроз не найдено",
    None: "⚪ Недостаточно данных",
}
ICON = {c.MALICIOUS: "🔴", c.SUSPICIOUS: "🟡", c.CLEAN: "🟢", None: "ℹ️"}
KIND_NAME = {"ip": "IP", "domain": "Домен", "url": "Ссылка", "hash": "Хэш", "email": "Почта"}
TG_LIMIT = 4000
VALUE_RE = re.compile(
    r"(?<![\w.-])(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]{1,62})(?![\w-])",
    re.IGNORECASE,
)


def _mark_values(escaped: str) -> str:
    return VALUE_RE.sub(lambda m: f"<code>{m.group(0)}</code>", escaped)


@dataclass
class Config:
    telegram_token: str = ""
    vt_key: str | None = None
    abuseipdb_key: str | None = None
    abusech_key: str | None = None
    allowed_users: set[int] = field(default_factory=set)
    vt_limiter: c.RateLimiter = field(default_factory=lambda: c.RateLimiter(4, 60))

    @classmethod
    def from_env(cls) -> "Config":
        users = {int(x) for x in os.getenv("ALLOWED_USERS", "").replace(" ", "").split(",") if x.strip().lstrip("-").isdigit()}
        return cls(
            telegram_token=os.getenv("TELEGRAM_TOKEN", ""),
            vt_key=os.getenv("VT_API_KEY") or None,
            abuseipdb_key=os.getenv("ABUSEIPDB_API_KEY") or None,
            abusech_key=os.getenv("ABUSECH_AUTH_KEY") or None,
            allowed_users=users,
        )


def _jobs(client: httpx.AsyncClient, ind: Indicator, cfg: Config) -> list:
    k = ind.kind
    if k == "ip":
        return [
            ("AbuseIPDB", c.abuseipdb(client, ind.value, cfg.abuseipdb_key)),
            ("VirusTotal", c.virustotal(client, "ip", ind.value, cfg.vt_key, cfg.vt_limiter)),
            ("GreyNoise", c.greynoise(client, ind.value)),
            ("ThreatFox", c.threatfox(client, "ip", ind.value, cfg.abusech_key)),
            ("Shodan InternetDB", c.shodan_internetdb(client, ind.value)),
            ("ip-api", c.ip_api(client, ind.value)),
        ]
    if k in ("domain", "email"):
        host = ind.host if k == "email" else ind.value
        root = registrable_domain(host)
        jobs = [
            ("VirusTotal", c.virustotal(client, "domain", host, cfg.vt_key, cfg.vt_limiter)),
            ("URLhaus", c.urlhaus(client, "domain", host, cfg.abusech_key)),
            ("ThreatFox", c.threatfox(client, "domain", host, cfg.abusech_key)),
            ("RDAP", c.rdap(client, root)),
            ("DNS", c.dns_records(client, host, root)),
        ]
        return jobs
    if k == "url":
        host = ind.host or ""
        root = registrable_domain(host)
        jobs = [
            ("VirusTotal", c.virustotal(client, "url", ind.value, cfg.vt_key, cfg.vt_limiter)),
            ("URLhaus", c.urlhaus(client, "url", ind.value, cfg.abusech_key)),
            ("ThreatFox", c.threatfox(client, "url", ind.value, cfg.abusech_key)),
        ]
        if not host.replace(".", "").isdigit():
            jobs.append(("RDAP", c.rdap(client, root)))
        return jobs
    if k == "hash":
        return [
            ("VirusTotal", c.virustotal(client, "hash", ind.value, cfg.vt_key, cfg.vt_limiter)),
            ("MalwareBazaar", c.malwarebazaar(client, ind.value, cfg.abusech_key)),
            ("ThreatFox", c.threatfox(client, "hash", ind.value, cfg.abusech_key)),
            ("URLhaus", c.urlhaus(client, "hash", ind.value, cfg.abusech_key)),
        ]
    return []


def overall(results: list[c.SourceResult]) -> int | None:
    levels = [r.level for r in results if r.level is not None and not r.error and not r.skipped]
    return max(levels) if levels else None


def format_report(ind: Indicator, results: list[c.SourceResult], verdict: bool = True) -> str:
    title = KIND_NAME.get(ind.kind, ind.kind)
    if ind.kind == "hash":
        title += f" {ind.hash_type.upper()}"
    out = [f"🔎 <b>{title}</b> <code>{html.escape(defang(ind.value))}</code>"]
    if verdict:
        level = overall(results)
        if level is None and any(r.skipped for r in results):
            out.append("Итог: <b>⚪ Нет оценки</b> — базам репутации нужны ключи (см. README)")
        else:
            out.append(f"Итог: <b>{VERDICT[level]}</b>")
    if ind.kind == "email":
        out.append("<i>Проверяю только домен почты, а не человека.</i>")
    skipped, failed = [], []
    order = sorted(results, key=lambda r: 9 if r.level is None else -r.level)
    for r in order:
        if r.skipped:
            skipped.append(f"{r.name} ({r.skipped})")
            continue
        if r.error:
            failed.append(f"{r.name}: {r.error}")
            continue
        out.append("")
        head = f"{ICON[r.level]} <b>{html.escape(r.name)}</b>"
        if r.link:
            head += f' — <a href="{html.escape(r.link, quote=True)}">открыть</a>'
        out.append(head)
        out.extend("• " + _mark_values(html.escape(line)) for line in r.lines)
    if failed:
        out += ["", "⚠️ Не ответили: " + html.escape("; ".join(failed))]
    if skipped:
        out += ["", "⏭ Пропущены: " + html.escape(", ".join(skipped))]
    text = "\n".join(out)
    if len(text) > TG_LIMIT:
        text = text[: TG_LIMIT - 20].rsplit("\n", 1)[0] + "\n…(обрезано)"
    return text


async def analyze(client: httpx.AsyncClient, ind: Indicator, cfg: Config) -> str:
    if ind.kind == "private_ip":
        return (f"🏠 <code>{html.escape(ind.value)}</code> — это локальный или служебный адрес. "
                "Он не виден из интернета, поэтому в базах угроз его нет.")
    jobs = _jobs(client, ind, cfg)
    if not jobs:
        return "Не понял, что это. Пришлите IP, домен, ссылку, хэш (MD5/SHA-1/SHA-256) или файл."
    results = await asyncio.gather(*(c._safe(name, coro) for name, coro in jobs))
    return format_report(ind, list(results))


async def subdomains(client: httpx.AsyncClient, domain: str) -> str:
    root = registrable_domain(domain)
    r = await c._safe("crt.sh", c.crtsh_subdomains(client, root))
    return format_report(Indicator("domain", root), [r], verdict=False)
