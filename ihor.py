#!/usr/bin/env python3
"""Личный двухзвенный VLESS XHTTP/REALITY, по одному профилю на установку."""

import base64
import contextlib
import fcntl
import hashlib
import http.client
import io
import ipaddress
import json
import os
import platform
import re
import resource
import shlex
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import termios
import time
import urllib.parse
import urllib.request
import uuid
import zipfile
from enum import StrEnum
from pathlib import Path

# Только значения для импорта в тестах. CLI требует локальные targets.
IHOR_IP = "192.0.2.10"
IHOR_PORT = 443
FINLAND_IP = "198.51.100.20"
FINLAND_PORT = 8443
SITE = "origin.example.org"
SITE_PORT = 443
RELEASE = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
ZIP_SIZE = 16754078
ZIP_SHA = "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
BIN_SHA = "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"
BASE = Path("/opt/ihor-twohop")
UNIT = Path("/etc/systemd/system/ihor-twohop.service")
WANTS = UNIT.parent / "multi-user.target.wants" / UNIT.name
RUN_DIR = Path("/run")
REPORT_DIR = Path("/root/vps-report")
REPORT_URL = "ssh://git@ssh.github.com:443/VadimPresident/vps-setup.git"
REPORT_HOST_KEY = ("[ssh.github.com]:443 ssh-ed25519 "
                   "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
OPERATIONS = {"install", "check", "remove"}
CERTS = "/etc/ssl/certs/ca-certificates.crt"
SYSTEMCTL = "/usr/bin/systemctl"
ENV = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": ""}
LOG = {"access": "none", "error": "none", "loglevel": "none"}
INTERRUPTS = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
UUID = r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"
LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOST = rf"(?:{LABEL}\.)+{LABEL}"
MODES = {"xray": 0o755, "config.json": 0o600, "profile.txt": 0o600, "receipt.json": 0o600}


class Stage(StrEnum):
    TARGETS = "targets"
    IDENTITY = "identity"
    LOCK = "lock"
    EXISTING = "existing"
    INPUT = "input"
    PORT = "port"
    DNS = "network_dns"
    TCP = "network_tcp"
    SITE_TCP = "network_site_tcp"
    TLS = "network_tls"
    DOWNLOAD = "download"
    CONFIG = "config"
    SERVICE = "service"
    POSTCHECK = "postcheck"
    AUTOSTART = "autostart"
    OWNERSHIP = "ownership"
    REMOVE = "remove"
    ROLLBACK = "rollback"
    COMPLETE = "complete"


_stage = Stage.TARGETS
_interrupt_phase = None


def stage(value):
    global _stage
    _stage = value


class Refusal(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Refusal(message)


def key_ok(value):
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        return False
    raw = base64.urlsafe_b64decode(value + "=")
    return any(raw) and base64.urlsafe_b64encode(raw).decode() == value + "="


def dns_name(value):
    return len(value) <= 253 and re.fullmatch(HOST, value) and not value.rsplit(".", 1)[1].isdigit()


def web_path(value):
    return (len(value) <= 2048 and value.startswith("/") and not value.startswith("//")
            and re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@/?\[\]-]*", value))


def parse_link(link, *, install_input=False):
    bad = "Не поддерживается формат ссылки Finland: нужна VLESS + REALITY + XHTTP, режим stream-one."
    need(0 < len(link) <= 4094 and link.startswith("vless://"), bad)
    uri, _, label = link.partition("#") if install_input else (link, "", "")
    need(label.isprintable() and not any(c.isspace() or not c.isprintable() for c in uri), bad)
    try:
        url = urllib.parse.urlsplit(uri)
        authority = re.fullmatch(rf"({UUID})@({re.escape(FINLAND_IP)}|{re.escape(SITE)}):{FINLAND_PORT}", url.netloc)
        need(authority is not None and url.path in ("", "/") and url.query.isascii()
             and not re.search(r"%(?![\da-fA-F]{2})", url.query), bad)
        pairs = urllib.parse.parse_qsl(url.query, keep_blank_values=True, strict_parsing=True,
                                       errors="strict", max_num_fields=24)
    except (ValueError, UnicodeError):
        raise Refusal(bad) from None
    uid, address = authority.groups()
    need(uuid.UUID(uid).int != 0, bad)
    p = dict(pairs)
    need(len(pairs) == len(p), "В ссылке Finland повторяются параметры.")
    if install_input:
        if p.get("mode", "") in ("", "auto"):
            p["mode"] = "stream-one"
        for key, values in {
            "support-x25519mlkem768": ("true",),
            "x_padding_bytes": ("100-1000",),
            "extra": ('{"mode":"stream-one"}', '{"mode":"stream-one","xPaddingBytes":"100-1000"}'),
        }.items():
            if p.get(key) in values:
                del p[key]
    required = {"type": "xhttp", "security": "reality", "mode": "stream-one"}
    defaults = {"encryption": ("none",), "flow": ("",), "pqv": ("",), "extra": ("", "{}")}
    need(all(p.get(k) == v for k, v in required.items())
         and all(k not in p or p[k] in values for k, values in defaults.items())
         and p.keys() <= required.keys() | defaults.keys() | {"pbk", "sni", "sid", "fp", "spx", "host", "path"}, bad)
    pbk, sni, sid, fp = (p.get(k, "") for k in ("pbk", "sni", "sid", "fp"))
    path, host, spider = p.get("path", "/"), p.get("host", ""), p.get("spx") or "/"
    need(key_ok(pbk) and dns_name(sni) and re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}", sid)
         and fp in {"chrome", "firefox", "safari", "ios", "edge"}
         and web_path(path) and web_path(spider) and "?" not in spider and (not host or dns_name(host)), bad)
    return address, outbound(FINLAND_IP, FINLAND_PORT, uid, path, host, sni, sid, pbk, fp, spider)


def stream(path, host, reality):
    return {"network": "xhttp", "security": "reality",
            "xhttpSettings": {"path": path, "host": host, "mode": "stream-one"}, "realitySettings": reality}


def outbound(ip, port, uid, path, host, sni, sid, public, fp="chrome", spider="/"):
    return {"tag": "relay", "protocol": "vless", "settings": {"vnext": [
        {"address": ip, "port": port, "users": [{"id": uid, "encryption": "none"}]}]},
        "streamSettings": stream(path, host, {"show": False, "serverName": sni, "shortId": sid,
                                              "password": public, "fingerprint": fp, "spiderX": spider})}


def entry_client(uid, path, sid, public):
    return outbound(IHOR_IP, IHOR_PORT, uid, path, "", SITE, sid, public)


def entry_server(uid, path, sid, private, relay):
    inbound = {"listen": IHOR_IP, "port": IHOR_PORT, "protocol": "vless", "tag": "entry",
               "settings": {"clients": [{"id": uid}], "decryption": "none"},
               "streamSettings": stream(path, "", {"show": False, "target": f"{FINLAND_IP}:{SITE_PORT}",
                                                   "serverNames": [SITE], "privateKey": private, "shortIds": [sid]})}
    return {"log": LOG, "inbounds": [inbound], "outbounds": [relay]}


def profile_text(uid, path, sid, public):
    p = {"encryption": "none", "security": "reality", "type": "xhttp", "mode": "stream-one",
         "sni": SITE, "fp": "chrome", "pbk": public, "sid": sid, "spx": "/", "path": path}
    q = urllib.parse.urlencode(p, quote_via=urllib.parse.quote)
    return f"vless://{uid}@{IHOR_IP}:{IHOR_PORT}?{q}#IHOR-Finland\n"


def local_client(profile):
    try:
        url = urllib.parse.urlsplit(profile.rstrip("\n"))
        p = dict(urllib.parse.parse_qsl(url.query, strict_parsing=True))
        out = entry_client(url.username, p["path"], p["sid"], p["pbk"])
        valid = (re.fullmatch(UUID, url.username or "") and key_ok(p["pbk"])
                 and re.fullmatch(r"/[0-9a-f]{32}", p["path"]) and re.fullmatch(r"[0-9a-f]{16}", p["sid"])
                 and profile_text(url.username, p["path"], p["sid"], p["pbk"]) == profile)
    except (ValueError, KeyError, TypeError):
        valid = False
    need(valid, "Локальный профиль повреждён; проверка остановлена.")
    return out


def child(argv, *, capture=False, timeout=30):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=timeout, env=ENV, cwd="/", check=False)


def ctl(*args, capture=False, check=True):
    try:
        result = child([SYSTEMCTL, "--system", "--no-pager", "--no-ask-password", *args], capture=capture)
    except (OSError, subprocess.SubprocessError):
        raise Refusal("Не удалось связаться с systemd или истёк срок операции.") from None
    need(not check or result.returncode == 0, "systemd не выполнил операцию для выделенной службы.")
    return result


def status():
    props = ("Id", "LoadState", "FragmentPath", "DropInPaths", "NeedDaemonReload", "ActiveState", "MainPID", "UnitFileState")
    result = ctl("show", "--all", *(f"--property={p}" for p in props), UNIT.name, capture=True, check=False)
    values = dict(line.split("=", 1) for line in result.stdout.decode("utf-8").splitlines() if "=" in line)
    need(all(p in values for p in props[:7]) and (result.returncode == 0 or values["LoadState"] == "not-found"),
         "Не удалось однозначно определить состояние службы в systemd.")
    return values


def unit_paths():
    result = ctl("show", "--property=UnitPath", "--value", capture=True)
    paths = result.stdout.decode().split()
    need(str(UNIT.parent) in paths and all(p.startswith("/") and "\\" not in p for p in paths),
         "Не удалось определить пути поиска юнитов systemd.")
    return {Path(p) for p in paths}


def lexists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def trusted_directory(path):
    for parent in (path, *path.parents):
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             "Обнаружен неожиданный владелец, права или символьная ссылка в системном пути.")


def unit_collisions(*, owned=False):
    # Защита также от ещё не загруженных drop-in и битых ссылок.
    for folder in unit_paths():
        for name in (UNIT.name, UNIT.name + ".d", "ihor-.service.d", "service.d",
                     UNIT.name + ".wants", UNIT.name + ".requires", UNIT.name + ".upholds"):
            path = folder / name
            if not (owned and path == UNIT) and lexists(path):
                raise Refusal("Обнаружен чужой юнит, дополнение или зависимость; ничего не перезаписывается.")
        if folder.is_dir():
            for sub in folder.iterdir():
                path = sub / UNIT.name
                if sub.name.endswith((".wants", ".requires", ".upholds")) and not (owned and path == WANTS):
                    need(not lexists(path), "Обнаружена чужая ссылка на юнит; она не будет изменена.")


def absent():
    need(not lexists(BASE) and not lexists(UNIT) and not lexists(WANTS),
         "Путь установки или юнит уже существует. Новая установка его не перезапишет.")
    unit_collisions()
    s = status()
    need(s["LoadState"] == "not-found" and s["ActiveState"] == "inactive" and s["MainPID"] == "0"
         and not s["FragmentPath"] and not s["DropInPaths"], "Имя службы уже занято.")


def unit_text(token):
    return f"""# ihor-twohop {token}
[Unit]
Description=IHOR private two-hop Xray
After=network.target network-online.target

[Service]
Type=exec
DynamicUser=yes
User=ihor-{token[:20]}
LoadCredential=config.json:{BASE}/config.json
ExecStart={BASE}/xray run -c %d/config.json
Restart=on-failure
RestartSec=2s
TimeoutStartSec=12s
TimeoutStopSec=10s
KillMode=control-group
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictSUIDSGID=yes
LockPersonality=yes
UMask=0077
LimitCORE=0
StandardInput=null
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
""".encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(obj):
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode() + b"\n"


def tls_context(*, h2=False):
    # Не наследуем SSLKEYLOGFILE, пользовательские CA или HTTP-прокси.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=CERTS)
    if h2:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["h2"])
    else:
        ctx.set_alpn_protocols(["http/1.1"])
    return ctx


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urllib.parse.urlsplit(newurl)
        need(url.scheme == "https" and url.netloc in {"github.com", "release-assets.githubusercontent.com"},
             "Источник загрузки перенаправил Xray на неподтверждённый адрес.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def unpack_xray(archive):
    need(len(archive) == ZIP_SIZE and sha(archive) == ZIP_SHA, "Размер или SHA-256 архива Xray не совпадает.")
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        info = zipped.getinfo("xray")
        need(stat.S_ISREG(info.external_attr >> 16) and info.file_size < 40 * 1024 * 1024,
             "В архиве отсутствует ожидаемый исполняемый файл Xray.")
        binary = zipped.read(info)
    need(sha(binary) == BIN_SHA, "SHA-256 исполняемого файла Xray не совпадает.")
    return binary


def download_xray():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), ReleaseRedirect(),
                                        urllib.request.HTTPSHandler(context=tls_context()))
    try:
        with opener.open(RELEASE, timeout=15) as response:
            # ponytail: один фиксированный архив, держим его в памяти; потоковый файл нужен только для больших выпусков.
            limit = time.monotonic() + 120
            archive = bytearray()
            while len(archive) <= ZIP_SIZE:
                need(time.monotonic() < limit, "Истекло время загрузки Xray.")
                chunk = response.read1(min(256 * 1024, ZIP_SIZE + 1 - len(archive)))
                if not chunk:
                    break
                archive.extend(chunk)
    except (OSError, ValueError, http.client.HTTPException):
        raise Refusal("Не удалось загрузить закреплённый выпуск Xray по HTTPS.") from None
    return unpack_xray(archive)


def terminal_prompt():
    try:
        with open("/dev/tty", "r+b", buffering=0) as tty:
            old = termios.tcgetattr(tty)
            hidden = old[:]
            mask = termios.ECHO | termios.ECHONL
            hidden[3] = (old[3] | termios.ICANON) & ~mask
            try:
                termios.tcsetattr(tty, termios.TCSAFLUSH, hidden)
                need(not termios.tcgetattr(tty)[3] & mask, "Не удалось отключить отображение ввода.")
                tty.write("Вставьте исходную личную ссылку Finland (ввод скрыт) и нажмите Enter: ".encode())
                # Linux ICANON отбрасывает хвост строки длиной более 4096 байт.
                data = tty.readline(4096)
                need(data.endswith(b"\n") and 1 < len(data) < 4096, "Ссылка не введена полностью или слишком длинная.")
            finally:
                termios.tcsetattr(tty, termios.TCSAFLUSH, old)
                tty.write(b"\n")
        return data[:-1].decode("utf-8", "strict")
    except (OSError, termios.error, UnicodeError):
        raise Refusal("Для скрытого ввода требуется исправный личный терминал /dev/tty.") from None


def show_profile(profile):
    try:
        with open("/dev/tty", "wb", buffering=0) as tty:
            need(os.isatty(tty.fileno()), "Профиль можно показать только в личном терминале.")
            need(tty.write(profile) == len(profile), "Профиль не удалось записать в терминал полностью.")
    except OSError:
        raise Refusal("Профиль можно показать только в личном терминале /dev/tty.") from None


def preflight_identity():
    need(os.geteuid() == 0, "Запустите команду от root на сервере IHOR.")
    release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines()
                   if "=" in line and not line.startswith("#"))
    need(platform.machine() == "x86_64" and shlex.split(release.get("ID", "")) == ["debian"]
         and shlex.split(release.get("VERSION_ID", "")) == ["13"], "Требуется Debian 13 amd64.")
    fib = Path("/proc/net/fib_trie").read_text()
    need(re.search(rf"\|-- {re.escape(IHOR_IP)}\n\s+/32 host LOCAL(?:\n|$)", fib),
         f"Адрес {IHOR_IP} не назначен этому серверу. Изменений нет.")
    trusted_directory(BASE.parent)
    trusted_directory(UNIT.parent)
    need(lexists(WANTS.parent), "Отсутствует штатный каталог автозапуска systemd; изменений нет.")
    trusted_directory(WANTS.parent)


def preflight_network(address):
    stage(Stage.PORT)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as v4, socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as v6:
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            v4.bind(("0.0.0.0", IHOR_PORT))
            v6.bind(("::", IHOR_PORT))
    except OSError:
        raise Refusal(f"Не удалось подтвердить, что TCP-порт {IHOR_PORT} свободен на сервере IHOR.") from None
    if address == SITE:
        stage(Stage.DNS)
        try:
            ips = {row[4][0] for row in socket.getaddrinfo(SITE + ".", FINLAND_PORT, type=socket.SOCK_STREAM)}
        except OSError:
            raise Refusal("Не удалось разрешить имя сервера Finland.") from None
        need(ips == {FINLAND_IP}, "Имя в ссылке Finland не соответствует закреплённому IP.")
    stage(Stage.TCP)
    try:
        with socket.create_connection((FINLAND_IP, FINLAND_PORT), timeout=5):
            pass
    except OSError:
        raise Refusal("Не удалось установить TCP-соединение с закреплённым входом Finland.") from None
    stage(Stage.SITE_TCP)
    try:
        with socket.create_connection((FINLAND_IP, SITE_PORT), timeout=5) as raw:
            stage(Stage.TLS)
            with tls_context(h2=True).wrap_socket(raw, server_hostname=SITE) as tls:
                need(tls.version() == "TLSv1.3" and tls.selected_alpn_protocol() == "h2",
                     "Сайт владельца не подтвердил TLS 1.3 и h2 для REALITY.")
    except OSError:
        raise Refusal("Не подтверждён TLS 1.3/h2 сайта владельца на закреплённом адресе.") from None


def xray_keys(binary):
    result = child([binary, "x25519"], capture=True)
    try:
        rows = dict(line.split(":", 1) for line in result.stdout.decode("ascii").splitlines() if ":" in line)
        private, public = (rows[k].strip() for k in ("PrivateKey", "Password (PublicKey)"))
    except (UnicodeError, KeyError):
        raise Refusal("Xray не вернул новую пару ключей ожидаемого формата.") from None
    need(result.returncode == 0 and key_ok(private) and key_ok(public) and private != public,
         "Xray не вернул новую пару ключей ожидаемого формата.")
    return private, public


def xray_test(binary, config):
    result = child([binary, "run", "-test", "-c", config])
    need(result.returncode == 0, "Закреплённый Xray не принял сформированный конфиг.")


def owned_file(path, mode, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == mode and info.st_size <= limit,
             "Файл установки имеет неожиданный тип, права, владельца или размер.")
        return file.read(limit + 1)


def report_directory():
    trusted_directory(REPORT_DIR)
    need(stat.S_IMODE(REPORT_DIR.lstat().st_mode) == 0o700, "Каталог /root/vps-report должен иметь права 0700.")


def load_targets():
    global IHOR_IP, FINLAND_IP, SITE
    bad = "Нужен безопасный /root/vps-report/targets (0600): два разных публичных IPv4 и DNS-имя в одной строке."
    try:
        report_directory()
        data = owned_file(REPORT_DIR / "targets", 0o600, 512)
        parts = re.fullmatch(rb"([!-~]+) +([!-~]+) +([!-~]+)\n?", data)
        need(parts is not None, bad)
        first, second, site = (part.decode("ascii") for part in parts.groups())
        entry, exit_ = ipaddress.IPv4Address(first), ipaddress.IPv4Address(second)
    except (OSError, ValueError, Refusal):
        raise Refusal(bad) from None
    need(entry != exit_ and all(ip.is_global and not ip.is_multicast and not ip.is_reserved for ip in (entry, exit_))
         and dns_name(site), bad)
    IHOR_IP, FINLAND_IP, SITE = first, second, site


def ownership():
    trusted_directory(BASE)
    need(stat.S_IMODE(BASE.lstat().st_mode) == 0o755 and {p.name for p in BASE.iterdir()} == MODES.keys(),
         "Состав каталога установки изменён; чужие файлы не затрагиваются.")
    receipt = json.loads(owned_file(BASE / "receipt.json", 0o600, 2048))
    need(isinstance(receipt, dict) and receipt.keys() == {"id", "config.json", "profile.txt"}
         and isinstance(receipt["id"], str) and re.fullmatch(r"[0-9a-f]{32}", receipt["id"]),
         "Не найден корректный маркер этой установки.")
    unit = unit_text(receipt["id"])
    need(owned_file(UNIT, 0o644, 4096) == unit, "Юнит изменён или не принадлежит этой установке.")
    need(sha(owned_file(BASE / "xray", 0o755, 40 * 1024 * 1024)) == BIN_SHA,
         "Исполняемый файл установки изменён.")
    config = owned_file(BASE / "config.json", 0o600, 16384)
    profile = owned_file(BASE / "profile.txt", 0o600, 8192)
    need(sha(config) == receipt["config.json"] and sha(profile) == receipt["profile.txt"],
         "Конфиг или профиль установки изменён.")
    enable_link()
    return profile


def enable_link():
    if not lexists(WANTS):
        return False
    trusted_directory(WANTS.parent)
    info = WANTS.lstat()
    need(stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and os.readlink(WANTS) == str(UNIT),
         "Найдена чужая ссылка автозапуска; она не будет изменена.")
    return True


def manager_owned():
    s = status()
    need(s["Id"] == UNIT.name and s["LoadState"] == "loaded" and s["FragmentPath"] == str(UNIT)
         and not s["DropInPaths"] and s["NeedDaemonReload"] == "no",
         "systemd не подтвердил исходный юнит без подмен и дополнений.")
    return s


def owns_listener(pid):
    try:
        proc = Path("/proc") / str(pid)
        if not (proc / "exe").samefile(BASE / "xray"):
            return False
        address = socket.inet_aton(IHOR_IP)[::-1].hex().upper() + f":{IHOR_PORT:04X}"
        targets = {f"socket:[{row[9]}]" for line in (proc / "net/tcp").read_text().splitlines()[1:]
                   if (row := line.split())[1] == address and row[3] == "0A"}
        for fd in (proc / "fd").iterdir():
            try:
                if os.readlink(fd) in targets:
                    return True
            except FileNotFoundError:
                pass
        return False
    except OSError:
        return False


def wait_listener(*, timeout=7):
    expires = time.monotonic() + timeout
    while True:
        s = manager_owned()
        if s["ActiveState"] == "active" and s["MainPID"].isdigit():
            pid = int(s["MainPID"])
            if pid > 1 and owns_listener(pid):
                return pid
        if time.monotonic() >= expires:
            raise Refusal("Служба не слушает закреплённый адрес своим процессом Xray.")
        time.sleep(0.2)


def probe_config(endpoint, client):
    # Закрытый локальный Unix-сокет; назначение фиксировано, прокси для других целей нет.
    incoming = {"protocol": "tunnel", "listen": str(endpoint), "settings": {
        "rewriteAddress": FINLAND_IP, "rewritePort": SITE_PORT, "allowedNetwork": "tcp"}}
    return {"log": LOG, "inbounds": [incoming], "outbounds": [client]}


def https_payload(raw):
    ctx = tls_context()
    with ctx.wrap_socket(raw, server_hostname=SITE) as tls:
        tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {SITE}\r\nConnection: close\r\n\r\n".encode("ascii"))
        with http.client.HTTPResponse(tls, method="HEAD") as response:
            response.begin()
            need(200 <= response.status < 400, "HTTPS-сайт владельца не подтвердил проход запроса по двум звеньям.")


def probe(binary, client):
    try:
        with tempfile.TemporaryDirectory(prefix="ihor-check-", dir=RUN_DIR) as name:
            endpoint, config = Path(name) / "s", Path(name) / "client.json"
            config.write_bytes(json_bytes(probe_config(endpoint, client)))
            xray_test(binary, config)
            proc = None
            try:
                with defer_interrupts():
                    proc = subprocess.Popen([binary, "run", "-c", config], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL, env=ENV, cwd="/")
                until = time.monotonic() + 5
                while not lexists(endpoint):
                    need(proc.poll() is None and time.monotonic() < until,
                         "Не запустился временный локальный клиент Xray.")
                    time.sleep(0.05)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
                    raw.settimeout(8)
                    raw.connect(str(endpoint))
                    https_payload(raw)
            finally:
                if proc is not None:
                    with finish_cleanup():
                        proc.kill()
                        proc.wait(timeout=5)
    except (OSError, http.client.HTTPException, subprocess.SubprocessError):
        raise Refusal("Не прошла HTTPS-проверка через оба звена; проверьте ссылку Finland и маршрут.") from None


@contextlib.contextmanager
def defer_interrupts():
    old = signal.pthread_sigmask(signal.SIG_BLOCK, INTERRUPTS)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


@contextlib.contextmanager
def finish_cleanup():
    # При успешной уборке пробы запрос отмены должен дойти до безопасной точки.
    if _interrupt_phase in ("transaction", "cancel_requested"):
        yield
        return
    old = {sig: signal.signal(sig, signal.SIG_IGN) for sig in INTERRUPTS}
    try:
        yield
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)


def put(path, data, mode, created):
    with defer_interrupts():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, "wb") as file:
            created[path] = os.fstat(fd)
            os.fchmod(fd, mode)
            file.write(data)
            file.flush()
            os.fsync(fd)


def stop_ours(expected_unit):
    need(owned_file(UNIT, 0o644, 4096) == expected_unit, "Юнит изменён; он не будет остановлен автоматически.")
    manager_owned()
    ctl("stop", UNIT.name)
    s = manager_owned()
    need(s["MainPID"] == "0" and s["ActiveState"] in ("inactive", "failed"),
         "Не удалось подтвердить остановку именно нашей службы.")


def delete_installation(created, expected_unit, started, enable_attempt):
    for path, saved in created.items():
        need(os.path.samestat(saved, path.lstat()), "Путь установки был подменён; он не будет удалён.")
    if started:
        stop_ours(expected_unit)
    if enable_attempt and enable_link():
        WANTS.unlink()
    for path in reversed(created):
        need(os.path.samestat(created[path], path.lstat()), "Путь установки был подменён; он не будет удалён.")
        if path == BASE:
            path.rmdir()
        else:
            path.unlink()
    if UNIT in created:
        ctl("daemon-reload")
        need(status()["LoadState"] == "not-found", "После удаления systemd всё ещё видит юнит с этим именем.")


def notice(message, *, error=False):
    fd, stream, original = ((2, sys.stderr, sys.__stderr__) if error else (1, sys.stdout, sys.__stdout__))
    try:
        print(message, file=stream, flush=True)
    except OSError:
        if stream is original and stream.fileno() == fd:
            # Не даём Python повторить неудачный сброс буфера при выходе (код 120).
            with open(os.devnull, "wb") as sink:
                os.dup2(sink.fileno(), fd)


def cancel_point():
    if _interrupt_phase == "cancel_requested":
        raise KeyboardInterrupt


def complete_operation():
    with defer_interrupts():
        cancel_point()
        # Учитываем сигнал, уже ожидающий доставки; опрос службы завершён.
        if _interrupt_phase == "transaction" and signal.sigpending() & INTERRUPTS:
            raise KeyboardInterrupt
        stage(Stage.COMPLETE)


def install():
    global _interrupt_phase
    stage(Stage.EXISTING)
    absent()
    stage(Stage.INPUT)
    address, relay = parse_link(terminal_prompt(), install_input=True)
    preflight_network(address)
    stage(Stage.DOWNLOAD)
    notice("Проверки сети пройдены. Загружается закреплённый Xray…")
    binary = download_xray()
    if _interrupt_phase == "operation":
        _interrupt_phase = "transaction"
    stage(Stage.EXISTING)
    absent()
    cancel_point()
    stage(Stage.CONFIG)
    files = {}
    started = enable_attempt = False
    expected_unit = None
    try:
        with defer_interrupts():
            BASE.mkdir(mode=0o700)
            files[BASE] = BASE.lstat()
        BASE.chmod(0o755)
        bin_path = BASE / "xray"
        cancel_point()
        put(bin_path, binary, MODES["xray"], files)
        cancel_point()
        private, public = xray_keys(bin_path)
        upstream_id = relay["settings"]["vnext"][0]["users"][0]["id"]
        uid = str(uuid.uuid4())
        need(uuid.UUID(uid) != uuid.UUID(upstream_id) and public != relay["streamSettings"]["realitySettings"]["password"],
             "Случайное совпадение учётных данных; запустите установку заново.")
        path, sid, token = "/" + os.urandom(16).hex(), os.urandom(8).hex(), os.urandom(16).hex()
        cfg = json_bytes(entry_server(uid, path, sid, private, relay))
        profile = profile_text(uid, path, sid, public)
        cancel_point()
        put(BASE / "config.json", cfg, MODES["config.json"], files)
        cancel_point()
        put(BASE / "profile.txt", profile.encode(), MODES["profile.txt"], files)
        cancel_point()
        put(BASE / "receipt.json", json_bytes({"id": token, "config.json": sha(cfg), "profile.txt": sha(profile.encode())}),
            MODES["receipt.json"], files)
        cancel_point()
        xray_test(bin_path, BASE / "config.json")
        cancel_point()
        stage(Stage.SERVICE)
        unit_collisions()
        expected_unit = unit_text(token)
        cancel_point()
        put(UNIT, expected_unit, 0o644, files)
        cancel_point()
        ctl("daemon-reload")
        cancel_point()
        manager_owned()
        cancel_point()
        started = True
        ctl("start", UNIT.name)
        cancel_point()
        pid = wait_listener()
        cancel_point()
        stage(Stage.POSTCHECK)
        probe(bin_path, local_client(profile))
        cancel_point()
        need(wait_listener() == pid, "Во время проверки процесс выделенной службы сменился.")
        cancel_point()
        stage(Stage.AUTOSTART)
        unit_collisions(owned=True)
        trusted_directory(WANTS.parent)
        need(not lexists(WANTS), "Ссылка автозапуска уже существует; она не будет перезаписана.")
        cancel_point()
        enable_attempt = True
        ctl("enable", UNIT.name)
        cancel_point()
        need(enable_link() and manager_owned().get("UnitFileState") == "enabled" and wait_listener() == pid,
             "Не удалось подтвердить автозапуск и работу проверенной службы.")
        complete_operation()
    except BaseException as original:
        if files and _stage is not Stage.COMPLETE:
            _interrupt_phase = None
            try:
                with finish_cleanup():
                    delete_installation(files, expected_unit, started, enable_attempt)
            except BaseException:
                stage(Stage.ROLLBACK)
                raise Refusal("Установка прервана, автоматический откат не подтверждён. Не запускайте профиль; проверьте выделенный юнит и каталог.") from original
        raise
    notice("Готово: оба звена проверены, автозапуск включён. Для переноса используйте команду profile в личном терминале.")


def check():
    global _interrupt_phase
    if _interrupt_phase == "operation":
        _interrupt_phase = "transaction"
    stage(Stage.OWNERSHIP)
    profile = ownership().decode("ascii")
    unit_collisions(owned=True)
    cancel_point()
    stage(Stage.AUTOSTART)
    need(enable_link() and manager_owned().get("UnitFileState") == "enabled", "Автозапуск выделенной службы не подтверждён.")
    cancel_point()
    stage(Stage.SERVICE)
    pid = wait_listener()
    cancel_point()
    stage(Stage.POSTCHECK)
    probe(BASE / "xray", local_client(profile))
    cancel_point()
    need(wait_listener() == pid, "Во время проверки процесс выделенной службы сменился.")
    complete_operation()
    notice("ОК: служба слушает своим процессом; HTTPS через оба звена подтверждён; автозапуск включён.")


def remove():
    stage(Stage.OWNERSHIP)
    ownership()
    unit_collisions(owned=True)
    files = {path: path.lstat() for path in (BASE, *(BASE / name for name in MODES), UNIT)}
    expected_unit = owned_file(UNIT, 0o644, 4096)
    stage(Stage.REMOVE)
    with finish_cleanup():
        delete_installation(files, expected_unit, True, True)
        need(not lexists(BASE) and not lexists(WANTS) and not lexists(UNIT), "Удаление не подтверждено полностью.")
        stage(Stage.COMPLETE)
    notice("Выделенная служба и её файлы удалены. Другие службы не изменены.")


def report_git(root, env, *args, capture=False):
    proc = None
    try:
        with defer_interrupts():
            proc = subprocess.Popen(["/usr/bin/git", *args], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, start_new_session=True)
        output, _ = proc.communicate(timeout=30)
    except BaseException:
        if proc is not None:
            with finish_cleanup():
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)
        raise
    finally:
        if proc is not None and proc.stdout is not None:
            proc.stdout.close()
    need(proc.returncode == 0, "git")
    return output


def publish_report(operation, stopped, result):
    global _interrupt_phase
    if operation not in OPERATIONS or not isinstance(stopped, Stage) or result not in {"ok", "refused", "interrupted", "error"}:
        return "REPORT_LOCAL_FAILED"
    failure = "REPORT_KEY_UNAVAILABLE"
    try:
        _interrupt_phase = "report"
        report_directory()
        key = REPORT_DIR / "id"
        info = key.lstat()  # Только метаданные: приватный ключ читает SSH, не Python.
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600, "key")
        failure = "REPORT_LOCAL_FAILED"
        trusted_directory(RUN_DIR)
        with tempfile.TemporaryDirectory(prefix="ihor-report-", dir=RUN_DIR) as root:
            root = Path(root)
            known = root / "known_hosts"
            known.write_text(REPORT_HOST_KEY, encoding="ascii")
            ssh = ["/usr/bin/ssh", "-T", "-F", "/dev/null", "-o", f"IdentityFile={key}",
                   "-o", "CertificateFile=none", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                   "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey", "-o", "ConnectTimeout=10",
                   "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
                   "-o", f"UserKnownHostsFile={known}", "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "UpdateHostKeys=no"]
            env = {"PATH": ENV["PATH"], "HOME": str(root), "TMPDIR": str(root), "LC_ALL": "C", "TZ": "UTC",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
                   "GIT_SSH_VARIANT": "ssh", "GIT_SSH_COMMAND": shlex.join(ssh),
                   "GIT_AUTHOR_NAME": "VPS Report", "GIT_COMMITTER_NAME": "VPS Report",
                   "GIT_AUTHOR_EMAIL": "vps-report@example.invalid", "GIT_COMMITTER_EMAIL": "vps-report@example.invalid",
                   "GIT_AUTHOR_DATE": "2000-01-01T00:00:00+00:00", "GIT_COMMITTER_DATE": "2000-01-01T00:00:00+00:00"}
            token = os.urandom(16).hex()
            ref, report = f"refs/heads/reports/{token}", Path("reports") / f"{token}.json"
            (root / report.parent).mkdir()
            (root / report).write_bytes(json_bytes({"operation": operation, "stage": stopped, "result": result}))
            report_git(root, env, "init", "--quiet", "--template=", "--object-format=sha1", "--initial-branch=report")
            report_git(root, env, "add", "--", str(report))
            report_git(root, env, "commit", "--quiet", "-m", "VPS status report")
            oid = report_git(root, env, "rev-parse", "--verify", "HEAD", capture=True).strip()
            need(re.fullmatch(rb"[0-9a-f]{40}", oid), "oid")
            failure = "REPORT_PUSH_UNCONFIRMED"
            report_git(root, env, "push", "--no-follow-tags", "--", REPORT_URL, f"HEAD:{ref}")
            failure = "REPORT_VERIFY_UNCONFIRMED"
            remote = report_git(root, env, "ls-remote", "--refs", "--exit-code", "--", REPORT_URL, ref, capture=True)
            with defer_interrupts():
                need(remote == oid + b"\t" + ref.encode("ascii") + b"\n", "ref")
                _interrupt_phase = None
    except KeyboardInterrupt:
        if failure in ("REPORT_PUSH_UNCONFIRMED", "REPORT_VERIFY_UNCONFIRMED"):
            return failure
        return "REPORT_INTERRUPTED"
    except (OSError, subprocess.SubprocessError, Refusal):
        return failure
    finally:
        _interrupt_phase = None
    return "REPORT_OK"


def interrupted(signum, frame):
    global _interrupt_phase
    if _interrupt_phase in ("transaction", "cancel_requested"):
        if _stage is not Stage.COMPLETE:
            _interrupt_phase = "cancel_requested"
        return
    if _interrupt_phase is None or (_interrupt_phase == "operation" and _stage is Stage.COMPLETE):
        return
    # После первой отмены не прерываем восстановление терминала и откат.
    _interrupt_phase = None
    raise KeyboardInterrupt


def main(argv):
    global _interrupt_phase
    if not argv or not ((len(argv) == 1 and argv[0] in OPERATIONS | {"profile"})
                        or (len(argv) == 2 and argv[0] in OPERATIONS and argv[1] == "--report")):
        notice("Использование: python3 -I /root/ihor.py (install | check | remove) [--report] | profile", error=True)
        return 2
    command = argv[0]
    stage(Stage.TARGETS)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    for sig in INTERRUPTS:
        signal.signal(sig, interrupted)
    fd = None
    caller_error = sys.exception()
    primary = None
    try:
        try:
            try:
                _interrupt_phase = "operation"
                need(os.geteuid() == 0, "Запустите команду от root на сервере IHOR.")
                load_targets()
                stage(Stage.IDENTITY)
                preflight_identity()
                stage(Stage.LOCK)
                with defer_interrupts():
                    fd = os.open(BASE.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise Refusal("Другая операция с установщиком ещё выполняется.") from None
                if command == "profile":
                    profile = ownership()
                    unit_collisions(owned=True)
                    show_profile(profile)
                    stage(Stage.COMPLETE)
                else:
                    {"install": install, "check": check, "remove": remove}[command]()
            except BaseException as error:
                primary = error
                raise
            finally:
                _interrupt_phase = None
        except KeyboardInterrupt as late:
            if late is primary:
                raise
            # Здесь отмена пришла на границе выхода, а не из самой операции.
            if primary is None:
                primary = late.__context__
                if primary is None or primary is caller_error:
                    raise
        finally:
            _interrupt_phase = None
            if fd is not None:
                os.close(fd)
        if primary is not None:
            raise primary
        result = "ok"
    except Refusal as error:
        result = "interrupted" if isinstance(error.__cause__, KeyboardInterrupt) else "refused"
        notice(f"Остановлено: {error}", error=True)
    except KeyboardInterrupt:
        if _stage is Stage.COMPLETE:
            result = "ok"
        else:
            result = "interrupted"
            notice("Операция прервана.", error=True)
    except Exception:
        result = "error"
        # Исключения библиотек могут включать URL или содержимое конфига.
        notice("Остановлено: системная ошибка или повреждённые файлы. Секреты не выводятся.", error=True)
    if len(argv) == 2:
        try:
            code = publish_report(command, _stage, result)
        except KeyboardInterrupt:
            code = "REPORT_INTERRUPTED"
        except Exception:
            code = "REPORT_LOCAL_FAILED"
        notice(code, error=True)
    return 0 if result == "ok" else 1


if __name__ == "__main__":
    code = main(sys.argv[1:])
    # Только при завершении процесса; Python может снять свои обработчики.
    signal.pthread_sigmask(signal.SIG_BLOCK, INTERRUPTS)
    sys.exit(code)