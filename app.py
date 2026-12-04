import os
import re
import ssl
import json
import time
import base64
import hmac
import socket
import sqlite3
import asyncio
import hashlib
import logging
import threading

import aiohttp
import dns.asyncresolver
import dns.resolver
from flask import Flask
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    Application, CommandHandler, CallbackQueryHandler,
    MessageHandler, filters, ContextTypes,
)

# ============ CONFIG ============
TOKEN = os.environ["TELEGRAM_TOKEN"]
ADMIN_ID = int(os.environ["ADMIN_ID"])
DB_PATH = os.environ.get("DB_PATH", "/tmp/panel.db")
SCAN_TIMEOUT = float(os.environ.get("SCAN_TIMEOUT", "1.5"))
CONCURRENCY = int(os.environ.get("CONCURRENCY", "40"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("panel")

# ============ HASH ID ============
HASH_PATTERNS = [
    ("MD5", 32, r"^[a-f0-9]{32}$"),
    ("SHA1", 40, r"^[a-f0-9]{40}$"),
    ("SHA224", 56, r"^[a-f0-9]{56}$"),
    ("SHA256", 64, r"^[a-f0-9]{64}$"),
    ("SHA384", 96, r"^[a-f0-9]{96}$"),
    ("SHA512", 128, r"^[a-f0-9]{128}$"),
    ("NTLM", 32, r"^[a-f0-9]{32}$"),
    ("MySQL4", 16, r"^[a-f0-9]{16}$"),
    ("CRC32", 8, r"^[a-f0-9]{8}$"),
    ("bcrypt", 60, r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$"),
    ("sha512crypt", 128, r"^\$6\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+$"),
    ("md5crypt", 34, r"^\$1\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+$"),
]

def hash_identify(h: str) -> dict:
    h = h.strip()
    matches = [n for n, ln, pat in HASH_PATTERNS if len(h) == ln and re.match(pat, h)]
    return {"input": h, "matches": matches}

# ============ JWT ============
WEAK_SECRETS = [
    "secret", "password", "123456", "admin", "key", "jwt", "test",
    "changeme", "supersecret", "mysecret", "secretkey", "dev", "prod",
    "jwtsecret", "token",
]

def _b64d(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def jwt_analyze(token: str) -> dict:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"error": "не JWT: должно быть 3 части"}
    header_b, payload_b, sig = parts
    out = {"raw_header": header_b, "raw_payload": payload_b}
    try:
        out["header"] = json.loads(_b64d(header_b))
        out["payload"] = json.loads(_b64d(payload_b))
    except Exception as e:
        return {"error": f"декод не удался: {e}"}

    alg = str(out["header"].get("alg", "")).lower()
    out["alg"] = alg
    if alg == "none":
        out["critical"] = "alg=none — подпись не проверяется, принимается как есть"

    found = []
    if alg in ("hs256", "hs384", "hs512"):
        hashfn = {"hs256": hashlib.sha256, "hs384": hashlib.sha384,
                  "hs512": hashlib.sha512}[alg]
        signing_input = f"{header_b}.{payload_b}".encode()
        for cand in WEAK_SECRETS:
            mac = hmac.new(cand.encode(), signing_input, hashfn).digest()
            if _b64e(mac) == sig:
                found.append(cand)
    out["weak_secrets"] = found
    if found:
        out["critical"] = f"слабый секрет: {found[0]}"
    return out

# ============ RECON ============
TECH_SIGNATURES = {
    "nginx": "nginx", "apache": "apache", "cloudflare": "cloudflare",
    "express": "express", "php": "php", "asp.net": "asp.net",
    "wordpress": "wordpress", "drupal": "drupal", "joomla": "joomla",
    "react": "react", "next.js": "next.js", "vue": "vue",
}

def parse_target(raw: str) -> str:
    raw = raw.strip().lower()
    raw = re.sub(r"^https?://", "", raw)
    raw = raw.split("/")[0].split(":")[0]
    return raw

async def dns_records(domain: str) -> dict:
    out = {}
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 3
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            answers = await resolver.resolve(domain, rtype)
            out[rtype] = [str(a) for a in answers]
        except Exception:
            out[rtype] = []
    return out

def tls_cert(domain: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((domain, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"error": "no cert"}
                subj = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))
                return {
                    "subject": subj.get("commonName"),
                    "issuer": issuer.get("organizationName") or issuer.get("commonName"),
                    "not_after": cert.get("notAfter"),
                    "san": [v for k, v in cert.get("subjectAltName", [])][:20],
                }
    except Exception as e:
        return {"error": str(e)}

async def http_probe(domain: str) -> dict:
    out = {}
    timeout = aiohttp.ClientTimeout(total=8)
    async with aiohttp.ClientSession(timeout=timeout) as s:
        for scheme in ("https", "http"):
            try:
                async with s.get(f"{scheme}://{domain}", allow_redirects=True) as r:
                    body = (await r.text(errors="ignore"))[:20000]
                    techs = set()
                    hay = (str(r.headers) + body).lower()
                    for name, sig in TECH_SIGNATURES.items():
                        if sig in hay:
                            techs.add(name)
                    out[scheme] = {
                        "status": r.status,
                        "server": r.headers.get("Server"),
                        "powered_by": r.headers.get("X-Powered-By"),
                        "content_type": r.headers.get("Content-Type"),
                        "final_url": str(r.url),
                        "cookies": list(r.cookies.keys())[:10],
                        "tech": sorted(techs),
                    }
                    break
            except Exception as e:
                out[scheme] = {"error": str(e)}
    return out

async def full_recon(domain: str) -> dict:
    domain = parse_target(domain)
    dns_task = asyncio.create_task(dns_records(domain))
    http_task = asyncio.create_task(http_probe(domain))
    cert = await asyncio.to_thread(tls_cert, domain)
    return {
        "target": domain,
        "dns": await dns_task,
        "tls": cert,
        "http": await http_task,
    }

# ============ PORTSCAN ============
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
    465, 587, 636, 873, 993, 995, 1025, 1080, 1433, 1521, 1723, 2049,
    2082, 2083, 2181, 2222, 2375, 2376, 3000, 3128, 3268, 3306, 3389,
    4000, 4369, 4444, 5000, 5432, 5555, 5601, 5672, 5900, 5984, 6000,
    6379, 6443, 7001, 7002, 8000, 8008, 8009, 8080, 8081, 8088, 8090,
    8161, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9200, 9300, 9418,
    10000, 11211, 15672, 27017, 27018, 50000, 50070,
]

async def _probe_port(host, port, timeout):
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return port
    except Exception:
        return None

async def scan_ports(host: str, ports=None, timeout=1.5, concurrency=40):
    ports = ports or COMMON_PORTS
    sem = asyncio.Semaphore(concurrency)

    async def one(p):
        async with sem:
            return await _probe_port(host, p, timeout)

    results = await asyncio.gather(*(one(p) for p in ports))
    open_ports = sorted(p for p in results if p)
    return {"target": host, "open": open_ports, "scanned": len(ports)}

# ============ SUBDOMAINS ============
SUB_WORDLIST = [
    "www", "mail", "api", "dev", "staging", "test", "admin", "portal", "vpn",
    "ftp", "smtp", "imap", "pop", "ns1", "ns2", "cdn", "static", "assets",
    "app", "beta", "demo", "internal", "intranet", "git", "gitlab",
    "jenkins", "grafana", "kibana", "prometheus", "monitor", "status",
    "dashboard", "auth", "sso", "oauth", "id", "login", "shop", "store",
    "blog", "news", "docs", "support", "help", "careers", "jobs", "files",
    "uploads", "backup", "db", "mysql", "postgres", "redis", "mongo",
    "elastic", "s3", "storage", "media", "img", "video", "proxy", "gw",
    "gateway", "edge", "node1", "node2", "cluster",
]

async def crtsh(domain: str) -> set:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    out = set()
    timeout = aiohttp.ClientTimeout(total=25)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as s:
            async with s.get(url) as r:
                if r.status != 200:
                    return out
                data = await r.json(content_type=None)
                for row in data[:5000]:
                    for name in str(row.get("name_value", "")).split("\n"):
                        name = name.strip().lower().lstrip("*.")
                        if name.endswith(domain):
                            out.add(name)
    except Exception:
        pass
    return out

async def brute_subs(domain: str, concurrency: int = 30) -> set:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 2
    sem = asyncio.Semaphore(concurrency)
    found = set()

    async def one(sub):
        host = f"{sub}.{domain}"
        async with sem:
            try:
                await resolver.resolve(host, "A")
                found.add(host)
            except Exception:
                return

    await asyncio.gather(*(one(s) for s in SUB_WORDLIST))
    return found

async def enumerate_subdomains(domain: str) -> dict:
    domain = parse_target(domain)
    crt, brute_res = await asyncio.gather(crtsh(domain), brute_subs(domain))
    return {"target": domain,
            "crt": sorted(crt)[:200],
            "brute": sorted(brute_res)}

# ============ DIRB ============
DIR_PATHS = [
    "/admin", "/admin/", "/admin/login", "/login", "/login/", "/signin",
    "/register", "/api", "/api/", "/api/v1", "/api/v2", "/v1", "/v2",
    "/graphql", "/swagger", "/swagger.json", "/openapi.json", "/api-docs",
    "/docs", "/redoc", "/.git/", "/.git/config", "/.env",
    "/.env.local", "/.env.production", "/config.php", "/wp-config.php",
    "/web.config", "/.htaccess", "/.htpasswd", "/backup.zip",
    "/backup.tar.gz", "/db.sql", "/dump.sql", "/data.sql", "/robots.txt",
    "/sitemap.xml", "/favicon.ico", "/crossdomain.xml", "/phpinfo.php",
    "/info.php", "/test.php", "/shell.php", "/debug", "/console",
    "/actuator", "/actuator/health", "/actuator/env", "/server-status",
    "/server-info", "/nginx_status", "/metrics", "/jenkins", "/grafana",
    "/kibana", "/prometheus", "/phpmyadmin", "/pma", "/adminer",
    "/manager/html", "/host-manager/html", "/.well-known/security.txt",
    "/health", "/status",
]

DIR_INTERESTING = {200, 201, 204, 301, 302, 307, 401, 403, 500}

async def _check_dir(session, base, path, sem):
    async with sem:
        url = base.rstrip("/") + path
        try:
            async with session.get(url, allow_redirects=False) as r:
                if r.status in DIR_INTERESTING:
                    return {"path": path, "status": r.status,
                            "len": r.headers.get("Content-Length"),
                            "server": r.headers.get("Server")}
        except Exception:
            return None

async def scan_dirs(domain: str, scheme="https", concurrency=25):
    domain = parse_target(domain)
    base = f"{scheme}://{domain}"
    timeout = aiohttp.ClientTimeout(total=6)
    sem = asyncio.Semaphore(concurrency)
    async with aiohttp.ClientSession(timeout=timeout) as s:
        res = await asyncio.gather(*(_check_dir(s, base, p, sem) for p in DIR_PATHS))
    found = [r for r in res if r]
    found.sort(key=lambda x: (x["status"], x["path"]))
    return {"target": domain, "scheme": scheme, "found": found}

# ============ REPORT ============
def _conn():
    c = sqlite3.connect(DB_PATH)
    c.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER, kind TEXT, target TEXT, payload TEXT
    )""")
    return c

def report_save(kind: str, target: str, data: dict) -> int:
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO scans(ts, kind, target, payload) VALUES (?,?,?,?)",
            (int(time.time()), kind, target,
             json.dumps(data, ensure_ascii=False)),
        )
        return cur.lastrowid

def report_recent(limit: int = 5) -> list:
    with _conn() as c:
        rows = c.execute(
            "SELECT id, ts, kind, target FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [{"id": r[0], "ts": r[1], "kind": r[2], "target": r[3]} for r in rows]

def report_dump(limit: int = 20) -> list:
    with _conn() as c:
        rows = c.execute(
            "SELECT id, ts, kind, target, payload FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [{"id": r[0], "ts": r[1], "kind": r[2], "target": r[3],
             "data": json.loads(r[4])} for r in rows]

# ============ TELEGRAM UI ============
PENDING = {}

def is_admin(user_id: int) -> bool:
    return user_id == ADMIN_ID

def main_menu() -> InlineKeyboardMarkup:
    kb = [
        [InlineKeyboardButton("Разведка", callback_data="recon"),
         InlineKeyboardButton("Порты", callback_data="ports")],
        [InlineKeyboardButton("Сабдомены", callback_data="subs"),
         InlineKeyboardButton("Директории", callback_data="dirs")],
        [InlineKeyboardButton("JWT", callback_data="jwt"),
         InlineKeyboardButton("Хэш", callback_data="hash")],
        [InlineKeyboardButton("Отчёт", callback_data="report"),
         InlineKeyboardButton("Статус", callback_data="status")],
    ]
    return InlineKeyboardMarkup(kb)

def back_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("Назад", callback_data="menu")]
    ])

def _cut(text: str, n: int = 3500) -> str:
    return text if len(text) <= n else text[:n] + "\n...обрезано"

def fmt_recon(d, sid):
    dns = d["dns"]; tls = d["tls"]; http = d["http"]
    lines = [f"Разведка {d['target']} (#{sid})"]
    for t in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        if dns.get(t):
            lines.append(f"{t}: {', '.join(dns[t][:5])}")
    if "error" not in tls:
        lines.append(f"TLS: {tls.get('subject')} / {tls.get('issuer')} / до {tls.get('not_after')}")
        if tls.get("san"):
            lines.append(f"SAN: {', '.join(tls['san'][:8])}")
    else:
        lines.append(f"TLS: {tls['error']}")
    for scheme, info in http.items():
        if "error" in info:
            lines.append(f"{scheme}: ошибка ({info['error'][:60]})")
        else:
            lines.append(f"{scheme}: {info['status']} server={info['server']} tech={','.join(info['tech'])}")
    return _cut("\n".join(lines))

def fmt_ports(d, sid):
    if not d["open"]:
        return f"Порты {d['target']} (#{sid}): открытых нет из {d['scanned']}"
    return f"Порты {d['target']} (#{sid}):\n" + ", ".join(str(p) for p in d["open"])

def fmt_subs(d, sid):
    lines = [f"Сабдомены {d['target']} (#{sid})",
             f"crt.sh: {len(d['crt'])}"]
    if d["crt"]:
        lines.append(", ".join(d["crt"][:30]))
    lines.append(f"brute: {len(d['brute'])}")
    if d["brute"]:
        lines.append(", ".join(d["brute"][:30]))
    return _cut("\n".join(lines))

def fmt_dirs(d, sid):
    if not d["found"]:
        return f"Директории {d['target']} (#{sid}): ничего интересного"
    lines = [f"Директории {d['target']} (#{sid})"]
    for f in d["found"][:60]:
        lines.append(f"{f['status']} {f['path']} len={f['len']}")
    return _cut("\n".join(lines))

def fmt_jwt(d, sid):
    if "error" in d:
        return f"JWT (#{sid}): {d['error']}"
    lines = [f"JWT (#{sid})", f"alg: {d.get('alg')}"]
    if d.get("critical"):
        lines.append(f"!! {d['critical']}")
    if d.get("weak_secrets"):
        lines.append(f"слабые секреты: {d['weak_secrets']}")
    lines.append("payload: " + json.dumps(d.get("payload", {}), ensure_ascii=False)[:1500])
    return _cut("\n".join(lines))

def fmt_hash(d, sid):
    if not d["matches"]:
        return f"Хэш (#{sid}): не распознан"
    return f"Хэш (#{sid}): {', '.join(d['matches'])}"

async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        await update.message.reply_text("Нет доступа.")
        return
    await update.message.reply_text("Панель. Выбирай модуль.", reply_markup=main_menu())

async def on_button(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    await q.answer()
    if not is_admin(q.from_user.id):
        await q.edit_message_text("Нет доступа.")
        return

    if q.data == "menu":
        await q.edit_message_text("Панель. Выбирай модуль.", reply_markup=main_menu())
        return
    if q.data == "status":
        await q.edit_message_text(
            f"Render Free: 512MB RAM, сон 15 мин.\n"
            f"Портов в списке: {len(COMMON_PORTS)}\n"
            f"Таймаут скана: {SCAN_TIMEOUT}с\n"
            f"Конкурентность: {CONCURRENCY}",
            reply_markup=back_menu(),
        )
        return
    if q.data == "report":
        rows = report_recent(10)
        if not rows:
            await q.edit_message_text("Сканов пока нет.", reply_markup=back_menu())
            return
        text = "Последние сканы:\n" + "\n".join(
            f"#{r['id']} {r['kind']} {r['target']}" for r in rows
        )
        await q.edit_message_text(text, reply_markup=back_menu())
        return

    prompts = {
        "recon": "Дай домен для разведки:",
        "ports": "Дай хост для скана портов:",
        "subs": "Дай домен для поиска сабдоменов:",
        "dirs": "Дай домен для фаззинга путей:",
        "jwt": "Вставь JWT токен:",
        "hash": "Вставь хэш:",
    }
    PENDING[update.effective_chat.id] = q.data
    await q.edit_message_text(prompts.get(q.data, "Дай цель:"),
                              reply_markup=back_menu())

async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        await update.message.reply_text("Нет доступа.")
        return
    action = PENDING.pop(update.effective_chat.id, None)
    if not action:
        await update.message.reply_text("Сначала выбери модуль.", reply_markup=main_menu())
        return

    raw = update.message.text.strip()
    await update.message.reply_text("Пошёл скан. Это может занять время.")

    try:
        if action == "recon":
            target = parse_target(raw)
            data = await full_recon(target)
            sid = report_save("recon", target, data)
            await update.message.reply_text(fmt_recon(data, sid), reply_markup=back_menu())

        elif action == "ports":
            target = parse_target(raw)
            data = await scan_ports(target, timeout=SCAN_TIMEOUT, concurrency=CONCURRENCY)
            sid = report_save("ports", target, data)
            await update.message.reply_text(fmt_ports(data, sid), reply_markup=back_menu())

        elif action == "subs":
            target = parse_target(raw)
            data = await enumerate_subdomains(target)
            sid = report_save("subs", target, data)
            await update.message.reply_text(fmt_subs(data, sid), reply_markup=back_menu())

        elif action == "dirs":
            target = parse_target(raw)
            data = await scan_dirs(target, concurrency=CONCURRENCY)
            sid = report_save("dirs", target, data)
            await update.mes