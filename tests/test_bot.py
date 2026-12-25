"""Тесты без сети: ответы баз подменены httpx.MockTransport."""
import asyncio
import json

import httpx
import pytest

from osint_bot import checks as c
from osint_bot.core import Config, analyze, overall, subdomains
from osint_bot.detect import defang, detect, extract_many, refang, registrable_domain

MAL_IP = "185.220.101.1"
CLEAN_IP = "8.8.8.8"
EVIL_HASH = "a" * 64


# ------------------------------------------------------------ определение типа

@pytest.mark.parametrize("text,kind", [
    ("8.8.8.8", "ip"), ("2001:4860:4860::8888", "ip"), ("192.168.1.10", "private_ip"),
    ("127.0.0.1", "private_ip"), ("example.com", "domain"), ("kaspi.kz", "domain"),
    ("evil[.]com", "domain"), ("hxxps://evil[.]com/login", "url"),
    ("https://example.com/a?b=1", "url"), ("example.com/path", "url"),
    ("d41d8cd98f00b204e9800998ecf8427e", "hash"), ("a" * 40, "hash"), (EVIL_HASH, "hash"),
    ("user@mail.ru", "email"), ("привет", "unknown"), ("ftp://x.com", "unknown"),
    ("12345", "unknown"), ("", "unknown"),
])
def test_detect(text, kind):
    assert detect(text).kind == kind


def test_refang_defang_roundtrip():
    assert refang("hxxps[:]//evil[.]com[.]") == "https://evil.com"
    assert defang("https://evil.com") == "hxxps[://]evil[.]com"
    assert refang(defang("https://evil.com/x")) == "https://evil.com/x"


def test_registrable_domain():
    assert registrable_domain("mail.example.com") == "example.com"
    assert registrable_domain("a.b.example.com.kz") == "example.com.kz"
    assert registrable_domain("kaspi.kz") == "kaspi.kz"


def test_extract_many_limit_and_dedup():
    text = "8.8.8.8\n8.8.8.8 evil.com hello 1.1.1.1 a.com b.com c.com d.com"
    got = extract_many(text)
    assert [i.value for i in got] == ["8.8.8.8", "evil.com", "1.1.1.1", "a.com", "b.com"]


def test_vt_url_id():
    assert c.vt_url_id("http://example.com/") == "aHR0cDovL2V4YW1wbGUuY29tLw"


def test_rate_limiter():
    rl = c.RateLimiter(2, 60)
    assert rl.try_acquire() and rl.try_acquire() and not rl.try_acquire()


# ------------------------------------------------------------ поддельные базы

def handler(request: httpx.Request) -> httpx.Response:
    host, path = request.url.host, request.url.path
    j = lambda data, code=200: httpx.Response(code, json=data)  # noqa: E731
    if host == "ip-api.com":
        ip = path.rsplit("/", 1)[-1]
        return j({"status": "success", "country": "Germany", "city": "Berlin", "isp": "Tor Exit",
                  "as": "AS60729", "proxy": ip == MAL_IP, "hosting": True, "mobile": False})
    if host == "internetdb.shodan.io":
        if path.endswith(CLEAN_IP):
            return j({"detail": "No information available"}, 404)
        return j({"ports": [22, 80, 443, 9001], "vulns": ["CVE-2023-38408"], "tags": ["tor"],
                  "hostnames": ["tor-exit.example"], "cpes": []})
    if host == "api.greynoise.io":
        if path.endswith(CLEAN_IP):
            return j({"ip": CLEAN_IP, "noise": False, "riot": True, "classification": "benign",
                      "name": "Google Public DNS", "last_seen": "2026-12-24"})
        return j({"ip": MAL_IP, "noise": True, "riot": False, "classification": "malicious",
                  "name": "unknown", "last_seen": "2026-12-24"})
    if host == "api.abuseipdb.com":
        assert request.headers["Key"] == "abkey"
        ip = request.url.params["ipAddress"]
        score = 100 if ip == MAL_IP else 0
        return j({"data": {"abuseConfidenceScore": score, "totalReports": 900 if score else 0,
                           "usageType": "Data Center", "isTor": ip == MAL_IP,
                           "lastReportedAt": "2026-12-24T10:00:00+00:00"}})
    if host == "www.virustotal.com":
        assert request.headers["x-apikey"] == "vtkey"
        if "notfound" in path:
            return j({"error": {"code": "NotFoundError"}}, 404)
        bad = MAL_IP in path or "evil" in path or EVIL_HASH in path or "ZXZpbC" in path
        attrs = {"last_analysis_stats": {"malicious": 12 if bad else 0, "suspicious": 1 if bad else 0,
                                         "harmless": 60, "undetected": 20},
                 "reputation": -40 if bad else 10, "as_owner": "Test AS"}
        if "/files/" in path:
            attrs.update(meaningful_name="invoice.exe", type_description="Win32 EXE",
                         popular_threat_classification={"suggested_threat_label": "trojan.agenttesla"})
        return j({"data": {"attributes": attrs}})
    if host == "threatfox-api.abuse.ch":
        assert request.headers["Auth-Key"] == "achkey"
        body = json.loads(request.content)
        term = body.get("search_term") or body.get("hash")
        if term in (MAL_IP, EVIL_HASH, "evil.com"):
            return j({"query_status": "ok", "data": [{"malware_printable": "Cobalt Strike",
                     "threat_type_desc": "Botnet C2", "confidence_level": 100, "first_seen": "2026-12-01 10:00:00 UTC"}]})
        return j({"query_status": "no_result", "data": "Your search did not yield any results"})
    if host == "urlhaus-api.abuse.ch":
        form = dict(x.split("=", 1) for x in request.content.decode().split("&"))
        val = next(iter(form.values()))
        if "evil" in val:
            if path.endswith("/host/"):
                return j({"query_status": "ok", "url_count": 3, "urls": [{"url_status": "online"}, {"url_status": "offline"}],
                          "urlhaus_reference": "https://urlhaus.abuse.ch/host/evil.com/"})
            return j({"query_status": "ok", "url_status": "online", "threat": "malware_download", "tags": ["exe"]})
        return j({"query_status": "no_results"})
    if host == "mb-api.abuse.ch":
        if EVIL_HASH in request.content.decode():
            return j({"query_status": "ok", "data": [{"signature": "AgentTesla", "file_name": "invoice.exe",
                     "file_type": "exe", "first_seen": "2026-11-30 08:00:00", "tags": ["exe", "AgentTesla"]}]})
        return j({"query_status": "hash_not_found"})
    if host == "dns.google":
        name, rtype = request.url.params["name"], request.url.params["type"]
        ans = {"A": [{"data": "93.184.216.34"}], "MX": [{"data": "10 mx.evil.com."}],
               "NS": [{"data": "ns1.evil.com."}], "TXT": [{"data": "v=spf1 -all"}]}.get(rtype, [])
        if name.startswith("_dmarc"):
            ans = []
        return j({"Status": 0, "Answer": ans})
    if host == "rdap.org":
        if path.endswith(".kz"):
            return j({"errorCode": 404}, 404)
        return j({"events": [{"eventAction": "registration", "eventDate": "2026-12-20T00:00:00Z"},
                             {"eventAction": "expiration", "eventDate": "2027-12-20T00:00:00Z"}],
                  "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                                                   ["fn", {}, "text", "NameCheap, Inc."]]]}]})
    if host == "crt.sh":
        return j([{"name_value": "www.example.com\n*.example.com"}, {"name_value": "vpn.example.com"},
                  {"name_value": "other.org"}])
    return httpx.Response(500)


@pytest.fixture
def client():
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def cfg(keys=True):
    return Config(vt_key="vtkey" if keys else None, abuseipdb_key="abkey" if keys else None,
                  abusech_key="achkey" if keys else None)


def run(coro):
    return asyncio.run(coro)


def test_malicious_ip(client):
    text = run(analyze(client, detect(MAL_IP), cfg()))
    assert "🔴 Опасно" in text
    assert "Рейтинг злоупотреблений: 100%" in text
    assert "Cobalt Strike" in text and "CVE-2023-38408" in text
    assert "185[.]220[.]101[.]1" in text  # адрес обезврежен
    assert "Пропущены" not in text and "Не ответили" not in text


def test_clean_ip(client):
    text = run(analyze(client, detect(CLEAN_IP), cfg()))
    assert "🟢 Угроз не найдено" in text
    assert "Google Public DNS" in text


def test_ip_without_keys_still_works(client):
    text = run(analyze(client, detect(MAL_IP), cfg(keys=False)))
    assert "🔴 Опасно" in text  # GreyNoise и Shodan работают без ключей
    assert "Пропущены: " in text and "VirusTotal (нет ключа)" in text


def test_evil_domain_new_and_listed(client):
    text = run(analyze(client, detect("evil[.]com"), cfg()))
    assert "🔴 Опасно" in text
    assert "Домен совсем новый" in text
    assert "DMARC: нет" in text and "Почту с этого домена легче подделать" in text
    assert "NameCheap" in text


def test_kz_domain_without_rdap(client):
    text = run(analyze(client, detect("kaspi.kz"), cfg()))
    assert "Для этой зоны данных RDAP нет" in text


def test_evil_url(client):
    text = run(analyze(client, detect("hxxps://evil[.]com/login"), cfg()))
    assert "🔴 Опасно" in text and "malware_download" in text
    assert "https://evil.com" not in text.replace("virustotal", "")


def test_evil_hash(client):
    text = run(analyze(client, detect(EVIL_HASH), cfg()))
    assert "🔴 Опасно" in text and "AgentTesla" in text and "trojan.agenttesla" in text


def test_unknown_hash_on_vt(client):
    text = run(analyze(client, detect("notfound" and "b" * 64), cfg()))
    assert "🟢" in text or "⚪" in text


def test_email_checks_domain_only(client):
    text = run(analyze(client, detect("boss@evil.com"), cfg()))
    assert "Проверяю только домен почты" in text


def test_private_ip(client):
    assert "локальный" in run(analyze(client, detect("10.0.0.5"), cfg()))


def test_network_error_is_reported(client):
    def broken(request):
        raise httpx.ConnectError("boom")
    bad = httpx.AsyncClient(transport=httpx.MockTransport(broken))
    text = run(analyze(bad, detect(CLEAN_IP), cfg()))
    assert "⚪ Недостаточно данных" in text and "Не ответили" in text


def test_subdomains(client):
    text = run(subdomains(client, "app.example.com"))
    assert "Найдено уникальных имён: 3" in text and "vpn[.]example[.]com" in text
    assert "Итог" not in text


def test_overall_ignores_info():
    assert overall([c.SourceResult("a"), c.SourceResult("b", level=0)]) == 0
    assert overall([c.SourceResult("a")]) is None


def test_long_report_is_cut(client):
    from osint_bot.core import format_report
    big = [c.SourceResult("x", level=0, lines=["строка " * 20] * 100)]
    assert len(format_report(detect(CLEAN_IP), big)) <= 4000


def test_dispatcher_builds():
    from osint_bot.bot import build_dispatcher
    dp = build_dispatcher(cfg())
    assert dp["cfg"].vt_key == "vtkey"
