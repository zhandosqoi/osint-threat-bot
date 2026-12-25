"""Telegram-бот для OSINT и быстрой проверки угроз (aiogram 3)."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

import httpx
from aiogram import BaseMiddleware, Bot, Dispatcher, F
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.filters import Command, CommandObject, CommandStart
from aiogram.types import BotCommand, Message, TelegramObject

from .core import Config, analyze, subdomains
from .detect import Indicator, detect, extract_many

log = logging.getLogger("osint_bot")
MAX_FILE = 20 * 1024 * 1024  # Bot API отдаёт ботам файлы до 20 МБ
COOLDOWN = 3.0  # секунд между запросами одного человека

HELP = (
    "<b>Бот проверки угроз</b>\n\n"
    "Пришлите одно или несколько значений (до 5, каждое с новой строки):\n"
    "• IP-адрес — репутация, жалобы, открытые порты, геолокация\n"
    "• домен или почту — репутация, DNS, SPF/DMARC, дата регистрации\n"
    "• ссылку — есть ли она в базах вредоносных и фишинговых ссылок\n"
    "• хэш MD5 / SHA-1 / SHA-256 — известное ли это вредоносное ПО\n"
    "• файл — бот посчитает SHA-256 и проверит хэш (сам файл никуда не отправляется)\n\n"
    "Можно присылать в обезвреженном виде: <code>hxxp://evil[.]com</code>\n\n"
    "Команды:\n"
    "/ip, /domain, /url, /hash — проверить конкретное значение\n"
    "/subs домен — поддомены из журналов сертификатов\n"
    "/myid — узнать свой Telegram ID\n\n"
    "Бот не открывает ссылки и не запускает файлы, а только спрашивает базы репутации."
)


def load_dotenv(*folders: Path) -> Path | None:
    """Ищет .env (и частую ошибку Блокнота — .env.txt) в папке проекта и в текущей папке."""
    for folder in folders:
        for name in (".env", ".env.txt"):
            path = folder / name
            if not path.is_file():
                continue
            for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                v = v.strip().strip('"').strip("'")
                if v:
                    os.environ.setdefault(k.strip(), v)
            return path
    return None


class AccessMiddleware(BaseMiddleware):
    """Пускает только людей из ALLOWED_USERS и ограничивает частоту запросов."""

    OPEN_COMMANDS = ("/start", "/help", "/myid")

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.last: dict[int, float] = {}

    async def __call__(self, handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
                       event: TelegramObject, data: dict[str, Any]) -> Any:
        if not isinstance(event, Message) or not event.from_user:
            return await handler(event, data)
        text = (event.text or "").split(maxsplit=1)[0].split("@")[0] if event.text else ""
        if text in self.OPEN_COMMANDS:
            return await handler(event, data)
        uid = event.from_user.id
        if self.cfg.allowed_users and uid not in self.cfg.allowed_users:
            await event.answer("Доступ закрыт. Попросите владельца бота добавить ваш ID (/myid).")
            return None
        now = time.monotonic()
        if now - self.last.get(uid, 0) < COOLDOWN:
            await event.answer("Подождите пару секунд перед следующим запросом.")
            return None
        self.last[uid] = now
        return await handler(event, data)


async def _run(message: Message, http: httpx.AsyncClient, cfg: Config, indicators: list[Indicator]) -> None:
    if not indicators:
        await message.answer("Не нашёл ни IP, ни домена, ни ссылки, ни хэша. /help — что умеет бот.")
        return
    wait = await message.answer("⏳ Проверяю…")
    for i, ind in enumerate(indicators):
        text = await analyze(http, ind, cfg)
        if i == 0:
            await wait.edit_text(text)
        else:
            await message.answer(text)


def build_dispatcher(cfg: Config) -> Dispatcher:
    dp = Dispatcher()
    dp.message.outer_middleware(AccessMiddleware(cfg))
    dp["cfg"] = cfg

    @dp.message(CommandStart())
    @dp.message(Command("help"))
    async def start(message: Message) -> None:
        await message.answer(HELP)

    @dp.message(Command("myid"))
    async def myid(message: Message) -> None:
        await message.answer(f"Ваш Telegram ID: <code>{message.from_user.id}</code>")

    @dp.message(Command("ip", "domain", "url", "hash"))
    async def explicit(message: Message, command: CommandObject, http: httpx.AsyncClient, cfg: Config) -> None:
        if not command.args:
            await message.answer(f"Напишите значение после команды, например: /{command.command} …")
            return
        await _run(message, http, cfg, extract_many(command.args))

    @dp.message(Command("subs"))
    async def subs(message: Message, command: CommandObject, http: httpx.AsyncClient) -> None:
        ind = detect(command.args or "")
        host = ind.host if ind.kind in ("url", "email") else ind.value
        if ind.kind not in ("domain", "url", "email"):
            await message.answer("Пример: /subs example.com")
            return
        wait = await message.answer("⏳ Ищу поддомены, это может занять до минуты…")
        await wait.edit_text(await subdomains(http, host))

    @dp.message(F.document)
    async def document(message: Message, bot: Bot, http: httpx.AsyncClient, cfg: Config) -> None:
        doc = message.document
        if doc.file_size and doc.file_size > MAX_FILE:
            await message.answer("Файл больше 20 МБ: Telegram не даёт боту его скачать. "
                                 "Посчитайте SHA-256 у себя (certutil -hashfile файл SHA256) и пришлите хэш.")
            return
        buf = await bot.download(doc)
        digest = hashlib.sha256(buf.getvalue()).hexdigest()
        buf.close()
        await message.answer(f"SHA-256 файла: <code>{digest}</code>")
        await _run(message, http, cfg, [Indicator("hash", digest, hash_type="sha256")])

    @dp.message(F.text)
    async def text(message: Message, http: httpx.AsyncClient, cfg: Config) -> None:
        await _run(message, http, cfg, extract_many(message.text))

    return dp


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    project = Path(__file__).resolve().parent.parent
    env_path = load_dotenv(project, Path.cwd())
    cfg = Config.from_env()
    if not cfg.telegram_token:
        if env_path is None:
            raise SystemExit(f"Не найден файл .env в папке {project}\n"
                             "Создайте его из .env.example: copy .env.example .env")
        raise SystemExit(f"В файле {env_path} пустая строка TELEGRAM_TOKEN=\n"
                         "Впишите после знака = токен от @BotFather, без пробелов и кавычек.")
    if env_path is not None and env_path.name == ".env.txt":
        log.warning("Файл называется .env.txt — лучше переименовать: ren .env.txt .env")
    if not cfg.allowed_users:
        log.warning("ALLOWED_USERS пуст: ботом может пользоваться кто угодно и тратить ваши лимиты API")
    for name, key in (("VirusTotal", cfg.vt_key), ("AbuseIPDB", cfg.abuseipdb_key), ("abuse.ch", cfg.abusech_key)):
        if not key:
            log.warning("Нет ключа %s — эта проверка будет пропускаться", name)

    bot = Bot(cfg.telegram_token, default=DefaultBotProperties(parse_mode=ParseMode.HTML,
                                                               link_preview_is_disabled=True))
    dp = build_dispatcher(cfg)
    await bot.set_my_commands([
        BotCommand(command="help", description="Что умеет бот"),
        BotCommand(command="ip", description="Проверить IP"),
        BotCommand(command="domain", description="Проверить домен"),
        BotCommand(command="url", description="Проверить ссылку"),
        BotCommand(command="hash", description="Проверить хэш файла"),
        BotCommand(command="subs", description="Поддомены из сертификатов"),
        BotCommand(command="myid", description="Мой Telegram ID"),
    ])
    timeout = httpx.Timeout(15.0, connect=10.0)
    headers = {"User-Agent": "osint-threat-bot/1.0"}
    async with httpx.AsyncClient(timeout=timeout, headers=headers) as http:
        dp["http"] = http
        log.info("Бот запущен")
        await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
