#!/usr/bin/env python3
"""Только синтетические данные, локальные файлы и закреплённый Xray --test."""

import contextlib
import errno
import importlib.util
import inspect
import io
import json
import os
import pty
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
from itertools import product
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("ihor", HERE / "ihor.py")
ih = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ih)
BIN = HERE / "xray"


def refused(call):
    try:
        call()
    except ih.Refusal as exc:
        return str(exc)
    raise AssertionError("Ожидался безопасный отказ")


def tty_check():
    value = uuid.uuid4().hex.encode()
    pid, fd = pty.fork()
    if pid == 0:
        try:
            ok = ih.terminal_prompt().encode() == value
            os._exit(0 if ok else 1)
        except BaseException:
            os._exit(2)
    output = b""
    sent = reaped = False
    expiration = time.monotonic() + 5
    try:
        while time.monotonic() < expiration:
            if not select.select([fd], [], [], max(0, expiration - time.monotonic()))[0]:
                break
            try:
                chunk = os.read(fd, 4096)
            except OSError as error:
                if error.errno != errno.EIO:  # Linux PTY: EIO после закрытия slave.
                    raise
                break
            if not chunk:
                break
            output += chunk
            if not sent and b"Enter" in output:
                os.write(fd, value + b"\n")
                sent = True
        while time.monotonic() < expiration:
            child, status = os.waitpid(pid, os.WNOHANG)
            reaped = child == pid
            if reaped:
                break
            time.sleep(0.01)
        assert reaped and os.waitstatus_to_exitcode(status) == 0 and sent and value not in output
    finally:
        os.close(fd)
        if not reaped:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


def targets_check(root):
    state = root / "pins"
    state.mkdir(mode=0o700)
    targets = state / "targets"
    # IETF global anycast examples, used only for offline IP validation.
    valid = b"192.0.0.9 192.0.0.10 origin.example.org\n"
    with patch.multiple(ih, REPORT_DIR=state, IHOR_IP=ih.IHOR_IP, FINLAND_IP=ih.FINLAND_IP, SITE=ih.SITE):
        out = io.StringIO()
        with patch.object(ih, "preflight_identity") as pf, contextlib.redirect_stderr(out):
            assert ih.main(["check"]) == 1 and "targets" in out.getvalue()
            pf.assert_not_called()
        for data in (b"", valid + b"second line\n", valid.replace(b".10", b".9"),
                     valid.replace(b"192.0.0.9", b"127.0.0.1"), valid.replace(b"192.0.0.9", b"224.0.0.1"),
                     valid.replace(b"192.0.0.9", b"192.0.2.10"), valid.replace(b".org", b".100")):
            targets.write_bytes(data)
            assert "targets" in refused(ih.load_targets)
        targets.write_bytes(valid)
        targets.chmod(0o644)
        assert "targets" in refused(ih.load_targets)
        targets.chmod(0o600)
        ih.load_targets()
        assert (ih.IHOR_IP, ih.FINLAND_IP, ih.SITE) == tuple(valid.decode().split())
        backing = state / "backing"
        targets.rename(backing)
        targets.symlink_to(backing)
        assert "targets" in refused(ih.load_targets)


def network_stages():
    for wanted in (ih.Stage.PORT, ih.Stage.DNS, ih.Stage.TCP, ih.Stage.SITE_TCP, ih.Stage.TLS):
        with patch.object(ih.socket, "socket") as sock, patch.object(ih.socket, "getaddrinfo") as dns, \
             patch.object(ih.socket, "create_connection") as connect, patch.object(ih, "tls_context") as tls:
            if wanted == ih.Stage.PORT:
                sock.return_value.__enter__.return_value.bind.side_effect = OSError
            elif wanted == ih.Stage.DNS:
                dns.side_effect = OSError
            elif wanted == ih.Stage.TCP:
                connect.side_effect = OSError
            elif wanted == ih.Stage.SITE_TCP:
                connect.side_effect = [contextlib.nullcontext(), OSError]
            else:
                tls.return_value.wrap_socket.side_effect = OSError
            refused(lambda: ih.preflight_network(ih.SITE if wanted == ih.Stage.DNS else ih.FINLAND_IP))
            assert ih._stage is wanted


def report_cli(root, link, events, probe):
    state, bare = root / "report-state", root / "report.git"
    state.mkdir(mode=0o700)
    key = state / "id"
    secret = "SYNTHETIC_REPORT_PRIVACY_SENTINEL"
    key.write_text(secret)
    original_git = ih.report_git
    calls = []

    def native(*args):
        return subprocess.run(["/usr/bin/git", *args], cwd=root, env={"PATH": ih.ENV["PATH"], "HOME": str(root),
                              "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10).stdout

    corrupt_readback = False
    interrupt_at = None

    def observe(work, env, *args, **kwargs):
        assert env["HOME"] == env["TMPDIR"] == str(work) and work.parent == root
        assert stat.S_IMODE(work.stat().st_mode) == 0o700
        assert "SSH_AUTH_SOCK" not in env and "GIT_CONFIG_COUNT" not in env and env["TZ"] == "UTC"
        assert (work / "known_hosts").read_text() == ih.REPORT_HOST_KEY
        if args[0] == "push":
            assert args[1:4] == ("--no-follow-tags", "--", ih.REPORT_URL)
            assert re.fullmatch(r"HEAD:refs/heads/reports/[0-9a-f]{32}", args[-1])
        calls.append(args[0])
        output = original_git(work, env, *args, **kwargs)
        if args[0] == interrupt_at:
            signal.raise_signal(signal.SIGINT)
        if corrupt_readback and args[0] == "ls-remote":
            return bytes([output[0] ^ 1]) + output[1:]
        return output

    def cli(*args, rc=0, code="", late=None):
        out, err = io.StringIO(), io.StringIO()
        hits = []
        if late:
            prefix, fault = late
            write = out.write

            def notify(text):
                if text.startswith(prefix):
                    hits.append(text)
                    if isinstance(fault, OSError):
                        raise fault
                    signal.raise_signal(fault)
                return write(text)

            out.write = notify
        calls.clear()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            actual = ih.main(list(args))
        if late:
            assert len(hits) == 1, (prefix, len(hits))
        assert actual == rc, (args, actual, rc)
        assert secret not in out.getvalue() + err.getvalue() and link not in out.getvalue() + err.getvalue()
        if code:
            assert err.getvalue().splitlines()[-1] == code
        else:
            assert "REPORT_" not in err.getvalue()
        assert not list(root.glob("ihor-report-*"))

    def read_new(operation, stage, result):
        if interrupt_at == "push":
            assert calls == ["init", "add", "commit", "rev-parse", "push"]
        else:
            assert calls == ["init", "add", "commit", "rev-parse", "push", "ls-remote"]
        refs = set(native("--git-dir", str(bare), "for-each-ref", "--format=%(refname)").decode().splitlines())
        added, = refs - seen
        assert seen <= refs and re.fullmatch(r"refs/heads/reports/[0-9a-f]{32}", added)
        seen.add(added)
        git = ("--git-dir", str(bare))
        file = f"reports/{added.rsplit('/', 1)[1]}.json"
        assert native(*git, "ls-tree", "-r", "--name-only", added) == (file + "\n").encode()
        data = native(*git, "show", f"{added}:{file}")
        assert json.loads(data) == {"operation": operation, "stage": stage, "result": result}
        log = native(*git, "log", "--format=%an|%ae|%cn|%ce|%at|%ct|%s", added)
        assert log == b"VPS Report|vps-report@example.invalid|VPS Report|vps-report@example.invalid|946684800|946684800|VPS status report\n"

    def cancel_case(mode, wanted, result):
        checking = mode == "check_wait"
        operation = "check" if checking else "install"
        hits = []
        before = len(events)
        profile = ih.ownership() if checking else None
        owns = ih.owns_listener

        def request():
            hits.append(ih._stage)
            signal.raise_signal(signal.SIGHUP)

        def listener(pid):
            if (mode == "install_wait" and ih._stage is ih.Stage.AUTOSTART or
                    checking and ih._stage is ih.Stage.POSTCHECK):
                request()
            return owns(pid)

        def observed_probe(binary, client):
            probe(binary, client, checking=checking)
            if mode == "unwind":
                raise ih.Refusal("Проверочный отказ")
            if mode == "early":
                with ih.finish_cleanup():
                    request()

        with patch.object(ih, "owns_listener", listener), patch.object(ih, "probe", observed_probe):
            old = sys.gettrace()
            if mode == "unwind":
                lines, first = inspect.getsourcelines(ih.install)
                boundary = next(first + i for i, line in enumerate(lines)
                                if line.strip() == "if files and _stage is not Stage.COMPLETE:")

                def trace(frame, event, arg):
                    if frame.f_code is ih.install.__code__ and event == "line" and frame.f_lineno == boundary:
                        assert type(sys.exception()) is ih.Refusal and str(sys.exception()) == "Проверочный отказ"
                        request()
                    return trace

                sys.settrace(trace)
            try:
                cli(operation, "--report", rc=1, code="REPORT_OK")
            finally:
                sys.settrace(old)
        assert hits == [wanted], (mode, hits)
        expected = ["probe"] if checking else ["daemon-reload", "start", "probe"]
        if mode == "install_wait":
            expected += ["enable"]
        if not checking:
            expected += ["stop", "daemon-reload"]
        assert events[before:] == expected, (mode, events[before:])
        assert (ih.status()["ActiveState"] == "active") == checking
        assert [ih.lexists(path) for path in (ih.BASE, ih.UNIT, ih.WANTS)] == [checking] * 3
        if checking:
            assert ih.enable_link() and ih.ownership() == profile
        read_new(operation, wanted, result)

    native("init", "--bare", "--template=", "--initial-branch=empty", str(bare))
    seen = set()
    with patch.multiple(ih, REPORT_DIR=state, RUN_DIR=root, REPORT_URL=bare.as_uri(), report_git=observe,
                        load_targets=lambda: None, preflight_identity=lambda: None), \
         patch.dict(os.environ, {"SSH_AUTH_SOCK": str(key), "GIT_CONFIG_COUNT": "1", "GIT_AUTHOR_NAME": secret}):
        with patch.object(ih, "probe", side_effect=RuntimeError(secret)):
            cli("install", "--report", rc=1, code="REPORT_OK")
        read_new("install", "postcheck", "error")
        with patch.object(ih, "terminal_prompt", side_effect=KeyboardInterrupt):
            cli("install", "--report", rc=1, code="REPORT_OK")
        read_new("install", "input", "interrupted")
        with patch.object(ih, "terminal_prompt", return_value=secret):
            cli("install", "--report", rc=1, code="REPORT_OK")
        read_new("install", "input", "refused")
        with patch.object(ih, "probe", side_effect=KeyboardInterrupt), \
             patch.object(ih, "delete_installation", side_effect=OSError(secret)):
            cli("install", "--report", rc=1, code="REPORT_OK")
        read_new("install", "rollback", "interrupted")
        key.unlink()
        cli("remove")
        assert not calls
        key.write_text(secret)
        before = len(events)
        cli("install", "--report", code="REPORT_OK", late=("Готово: оба звена", signal.SIGINT))
        assert events[before:] == ["daemon-reload", "start", "probe", "enable"]
        assert ih.enable_link() and ih.ownership()
        read_new("install", "complete", "ok")
        with patch.object(ih, "probe", lambda binary, client: probe(binary, client, checking=True)):
            cli("check", "--report", code="REPORT_OK", late=("ОК: служба слушает", BrokenPipeError(secret)))
            read_new("check", "complete", "ok")
            corrupt_readback = True
            cli("check", "--report", code="REPORT_VERIFY_UNCONFIRMED")
            read_new("check", "complete", "ok")
            corrupt_readback = False
            with patch.object(ih, "REPORT_URL", (root / "missing.git").as_uri()):
                cli("check", "--report", code="REPORT_PUSH_UNCONFIRMED")
            assert calls == ["init", "add", "commit", "rev-parse", "push"]
            key.chmod(0o644)
            cli("check", "--report", code="REPORT_KEY_UNAVAILABLE")
            assert not calls
            key.unlink()
            cli("check")
            assert not calls
        with patch.object(ih, "show_profile") as shown:
            cli("profile", "--report", rc=2)
            assert not shown.called and not calls
            cli("profile")
            shown.assert_called_once_with(ih.ownership())
            assert not calls
        key.write_text(secret)
        before = len(events)
        cli("remove", "--report", code="REPORT_OK", late=("Выделенная служба и её файлы удалены", signal.SIGHUP))
        assert events[before:] == ["stop", "daemon-reload"]
        assert not any(ih.lexists(path) for path in (ih.BASE, ih.UNIT, ih.WANTS))
        read_new("remove", "complete", "ok")
        assert events[-2:] == ["stop", "daemon-reload"]
        key.unlink()
        cli("remove", "--report", rc=1, code="REPORT_KEY_UNAVAILABLE")
        assert not calls
        assert len(seen) == 8
        key.write_text(secret)
        cancel_case("install_wait", ih.Stage.AUTOSTART, "interrupted")
        cancel_case("unwind", ih.Stage.POSTCHECK, "refused")
        cancel_case("early", ih.Stage.POSTCHECK, "interrupted")
        interrupt_at = "push"
        cli("install", "--report", code="REPORT_PUSH_UNCONFIRMED")
        read_new("install", "complete", "ok")
        interrupt_at = "ls-remote"
        with patch.object(ih, "probe", side_effect=RuntimeError(secret)):
            cli("check", "--report", rc=1, code="REPORT_VERIFY_UNCONFIRMED")
        read_new("check", "postcheck", "error")
        interrupt_at = None
        cancel_case("check_wait", ih.Stage.POSTCHECK, "interrupted")
        assert len(seen) == 14
        exit_cli(root, read_new, calls)
        cli("remove")
        assert not calls


def exit_cli(root, read_new, calls):
    # Real Python shutdown; use the existing bare Git and substitute only host dependencies.
    child = r'''
import fcntl, importlib.util, inspect, os, signal, sys
from pathlib import Path
src, mode = sys.argv[1:]
spec = importlib.util.spec_from_file_location("ihor", src)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
root = Path.cwd()
h.BASE, h.RUN_DIR, h.REPORT_DIR = root / "base", root, root / "report-state"
h.REPORT_URL = (root / "report.git").as_uri()
h.load_targets = h.preflight_identity = lambda: None
h.trusted_directory = lambda path: None
h.ownership = lambda: b"synthetic"
h.unit_collisions = lambda **kwargs: None
h.enable_link = lambda: True
h.manager_owned = lambda: {"UnitFileState": "enabled"}
h.wait_listener = lambda: 123
h.local_client = lambda profile: None
def mark(event):
    with (root / "exit-events").open("a") as out:
        out.write(event + "\n")
def probe(*args):
    mark("probe")
    if mode == "cancel":
        signal.raise_signal(signal.SIGHUP)
    if mode == "refused":
        raise h.Refusal("Проверочный отказ")
    if mode in ("stderr", "error"):
        raise RuntimeError("SYNTHETIC_REPORT_PRIVACY_SENTINEL")
h.probe = probe
unwind = mode in ("refused", "error")
lock_fd = None
close = os.close
def observe_close(fd):
    if fd == lock_fd and os.path.samestat(os.fstat(fd), root.stat()):
        mark("close")
    return close(fd)
if unwind:
    os.close = observe_close
    lines, first = inspect.getsourcelines(h.main)
    boundary = next(first + i for i, line in enumerate(lines) if line.strip() == "_interrupt_phase = None")
git = h.report_git
def observe(work, env, *args, **kwargs):
    if unwind and args[0] == "init":
        other = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            try:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                mark("lock_held")
            else:
                mark("lock_released")
        finally:
            close(other)
    mark(args[0])
    return git(work, env, *args, **kwargs)
h.report_git = observe
def trace(frame, event, result):
    global lock_fd
    if unwind and frame.f_code is h.main.__code__ and event == "line" and frame.f_lineno == boundary:
        assert isinstance(sys.exception(), h.Refusal if mode == "refused" else RuntimeError)
        lock_fd = frame.f_locals["fd"]
        assert os.path.samestat(os.fstat(lock_fd), root.stat())
        mark("unwind_SIGHUP")
        signal.raise_signal(signal.SIGHUP)
    if not unwind and frame.f_code is h.main.__code__ and event == "return":
        assert frame.f_locals["code"] == "REPORT_OK"
        mark("after_REPORT_OK")
        if mode == "signal":
            signal.raise_signal(signal.SIGHUP)
            mark("after_SIGHUP")
    return trace
sys.settrace(trace)
if mode == "cancel":
    try:
        raise IndexError("unrelated caller exception")
    except IndexError:
        sys.exit(h.main(["check", "--report"]))
elif unwind:
    rc = h.main(["check", "--report"])
    mark("after_main")
    sys.exit(rc)
else:
    sys.exit(h.main(["check", "--report"]))
'''
    for mode, result in (("signal", "ok"), ("stdout", "ok"), ("stderr", "error"),
                         ("refused", "refused"), ("error", "error"), ("cancel", "interrupted")):
        rc = int(result != "ok")
        events = root / "exit-events"
        events.unlink(missing_ok=True)
        stdout = stderr = subprocess.PIPE
        with contextlib.ExitStack() as stack:
            if mode in ("stdout", "stderr"):
                read_fd, write_fd = os.pipe()
                os.close(read_fd)
                stack.callback(os.close, write_fd)
                if mode == "stdout":
                    stdout = write_fd
                else:
                    stderr = write_fd
            proc = subprocess.run(["/usr/bin/python3", "-I", "-B", "-c", child, str(HERE / "ihor.py"), mode],
                                  cwd=root, stdout=stdout, stderr=stderr, timeout=15, check=False)
        log = events.read_text().splitlines()
        visible = (proc.stdout or b"") + (proc.stderr or b"")
        assert proc.returncode == rc, (mode, proc.returncode, rc)
        assert b"Traceback" not in visible and b"SYNTHETIC_REPORT_PRIVACY_SENTINEL" not in visible
        if mode in ("refused", "error", "cancel"):
            assert proc.stderr.splitlines()[-1] == b"REPORT_OK"
        else:
            assert proc.stderr == (b"REPORT_OK\n" if mode != "stderr" else None)
        tail = ["after_REPORT_OK", "after_SIGHUP"] if mode == "signal" else ["after_REPORT_OK"]
        head = ["probe"]
        if mode in ("refused", "error"):
            head += ["unwind_SIGHUP", "close", "lock_released"]
            tail = ["after_main"]
        assert log[:len(head)] == head and log[-len(tail):] == tail, (mode, log)
        calls[:] = log[len(head):-len(tail)]
        read_new("check", "postcheck" if rc else "complete", result)
        assert not list(root.glob("ihor-report-*"))


def run():
    if not __debug__:
        raise SystemExit("TEST_OPTIMIZED_UNSUPPORTED: запустите тест без -O.")
    os.umask(0o077)
    archive = (HERE / "Xray-linux-64.zip").read_bytes()
    binary = ih.unpack_xray(archive)
    assert binary == BIN.read_bytes()
    assert "SHA-256" in refused(lambda: ih.unpack_xray(archive[:-1] + bytes([archive[-1] ^ 1])))
    print("OK: проверены два SHA-256 и отказ при подмене байта архива.")

    _, upstream_pub = ih.xray_keys(BIN)
    upstream_id = str(uuid.uuid4())
    params = {"type": "xhttp", "security": "reality", "mode": "stream-one", "encryption": "none",
              "pbk": upstream_pub, "sni": ih.SITE, "sid": os.urandom(8).hex(), "fp": "chrome",
              "path": "/finland-test", "host": "", "spx": "/", "flow": "", "pqv": ""}
    prefix = f"vless://{upstream_id}@{ih.FINLAND_IP}:{ih.FINLAND_PORT}?"
    link = prefix + urllib.parse.urlencode(params, quote_via=urllib.parse.quote) + "#synthetic"
    original_query = prefix + urllib.parse.urlencode({k: v for k, v in params.items() if k != "mode"},
                                                      quote_via=urllib.parse.quote)
    metadata = {"support-x25519mlkem768": "true", "x_padding_bytes": "100-1000",
                "extra": '{"mode":"stream-one","xPaddingBytes":"100-1000"}'}
    original = original_query + "&" + urllib.parse.urlencode(metadata) + "#synthetic export"
    address, relay = ih.parse_link(link)
    assert address == ih.FINLAND_IP
    assert ih.parse_link(link.replace(ih.FINLAND_IP, ih.SITE)) == (ih.SITE, relay)
    assert ih.parse_link(link.replace("#synthetic", "&extra=%7B%7D#synthetic")) == (address, relay)
    negatives = [link.replace("8443", "443", 1), link.replace(ih.FINLAND_IP, "127.0.0.1"),
                 link.replace("reality", "tls"), link.replace("stream-one", "auto"),
                 link.replace("path=%2F", "path=%2G"), link.replace("host=&", "host=evil%0Ahost.com&"),
                 link.replace("flow=&", "flow=xtls-rprx-vision&"), link.replace("pqv=", "pqv=unsupported"),
                 link.replace("spx=%2F", "spx=%2F%2Fexample.com"),
                 link.replace(upstream_pub, upstream_pub[:-1] + "!"), link + "\n",
                 link.replace("#synthetic", "&type=xhttp#synthetic"),
                 link.replace("#synthetic", "&extra=%7B%22headers%22%3A%7B%7D%7D#synthetic"),
                 link.replace("spx=%2F", "spx=%2F%3Fr%3D0-999999999"),
                 link.replace(upstream_pub, "A" * 43),
                 link.replace("#synthetic", "&unknown=#synthetic")]
    for wrong in negatives:
        err = refused(lambda: ih.parse_link(wrong))
        assert upstream_id not in err and upstream_pub not in err and wrong not in err
    print(f"OK: разбор обоих разрешённых адресов, {len(negatives)} отказов без раскрытия ссылки.")

    with tempfile.TemporaryDirectory(prefix="case-", dir=HERE) as name:
        root = Path(name)
        targets_check(root)
        network_stages()
        private, public = ih.xray_keys(BIN)
        uid, sid, path = str(uuid.uuid4()), os.urandom(8).hex(), "/" + os.urandom(16).hex()
        profile = ih.profile_text(uid, path, sid, public)
        assert all(secret not in profile for secret in (upstream_id, upstream_pub, private))
        assert refused(lambda: ih.local_client(profile.replace(ih.IHOR_IP, "127.0.0.1")))
        configs = {"server": ih.entry_server(uid, path, sid, private, relay),
                   "client": ih.probe_config(Path("/run") / "ihor-synthetic-socket", ih.local_client(profile))}
        outgoing = configs["server"]["outbounds"]
        assert len(outgoing) == 1 and outgoing[0]["protocol"] == "vless"
        assert outgoing[0]["settings"]["vnext"][0]["address"] == ih.FINLAND_IP
        assert configs["server"]["inbounds"][0]["settings"]["clients"] == [{"id": uid}]
        for name, cfg in configs.items():
            conf = root / (name + ".json")
            conf.write_bytes(ih.json_bytes(cfg))
            ih.xray_test(BIN, conf)
        print("OK: реальный xray run -test для IHOR и проверочного клиента, разделение учётных данных, один VLESS-выход.")

        # Native Xray behavior, without TCP/UDP egress: only the fixed rewritten destination gets an HTTP response.
        original_config = ih.probe_config
        matched = {"protocol": "blackhole", "tag": "match", "settings": {"response": {"type": "http"}}}

        def verify_tunnel_config(endpoint, client):
            cfg = original_config(endpoint, client)
            cfg["outbounds"].insert(0, {"protocol": "blackhole", "tag": "miss"})
            cfg["routing"] = {"rules": [{"type": "field", "network": "tcp", "ip": [ih.FINLAND_IP],
                                         "port": str(ih.SITE_PORT), "outboundTag": "match"}]}
            return cfg

        def verify_tunnel_payload(raw):
            raw.sendall(b"HEAD / HTTP/1.1\r\nHost: local\r\n\r\n")
            assert raw.recv(256).startswith(b"HTTP/1.1 403")

        with patch.multiple(ih, FINLAND_IP="192.0.2.1", SITE_PORT=8443, RUN_DIR=root,
                            probe_config=verify_tunnel_config, https_payload=verify_tunnel_payload):
            ih.probe(BIN, matched)
        assert not list(root.glob("ihor-check-*"))
        print("OK: реальный Unix-сокет Xray применяет закреплённое назначение, проба убрала свои файлы; сетевого выхода не было.")

        # All paths and manager/network operations are intercepted before exercising the real lifecycle.
        base, service = root / "ihor-twohop", root / ih.UNIT.name
        wants = root / "multi-user.target.wants" / service.name
        wants.parent.mkdir()
        events = []
        states = {"active": False, "fail_probe": True}

        def ctl(*args, **kwargs):
            op, *_ = args
            assert op in {"daemon-reload", "start", "stop", "enable"}
            events.append(op)
            if op == "start":
                assert service.is_file() and not wants.is_symlink() and base.is_dir()
                states["active"] = True
            elif op == "stop":
                assert service.is_file() and base.is_dir()
                states["active"] = False
            elif op == "enable":
                assert states["active"] and events[-2] == "probe"
                wants.symlink_to(service)

        def status():
            return {"Id": service.name, "LoadState": "loaded" if service.is_file() else "not-found",
                    "FragmentPath": str(service) if service.is_file() else "", "DropInPaths": "",
                    "NeedDaemonReload": "no", "ActiveState": "active" if states["active"] else "inactive",
                    "MainPID": "123" if states["active"] else "0", "UnitFileState": "enabled" if wants.is_symlink() else "disabled"}

        def probe(_, client, *, checking=False):
            assert states["active"] and wants.is_symlink() == checking
            config = json.loads((base / "config.json").read_bytes())
            incoming = config["inbounds"][0]
            assert incoming["settings"]["clients"] == [{"id": client["settings"]["vnext"][0]["users"][0]["id"]}]
            assert config["outbounds"] == [relay]
            events.append("probe")
            if states["fail_probe"]:
                raise ih.Refusal("Проверочный отказ")

        # /root is intentionally private. Skip its ancestor rule only for disposable test paths.
        trust = ih.trusted_directory
        def fixture_trust(folder):
            assert folder.is_relative_to(root) and stat.S_ISDIR(folder.lstat().st_mode)
            assert not folder.lstat().st_mode & 0o022

        with contextlib.ExitStack() as stack:
            for k, v in {"BASE": base, "UNIT": service, "WANTS": wants, "ctl": ctl, "status": status,
                         "probe": probe, "unit_paths": lambda: {root}, "terminal_prompt": lambda: link,
                         "preflight_network": lambda address: None, "download_xray": lambda: binary,
                         "owns_listener": lambda pid: pid == 123, "trusted_directory": fixture_trust}.items():
                stack.enter_context(patch.object(ih, k, v))
            silent = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            foreign = root / "ihor-.service.d"
            foreign.mkdir()
            assert "чужой юнит" in refused(ih.install) and foreign.is_dir() and not events
            foreign.rmdir()
            assert refused(ih.install) == "Проверочный отказ"
            assert events == ["daemon-reload", "start", "probe", "stop", "daemon-reload"]
            assert not any(ih.lexists(p) for p in (base, service, wants)) and not states["active"]
            states["fail_probe"] = False
            events.clear()
            with patch.object(ih, "terminal_prompt", return_value=original) as pasted, \
                 patch.object(ih, "preflight_network", wraps=ih.preflight_network) as preflight, \
                 patch.object(ih, "download_xray", wraps=ih.download_xray) as download, \
                 contextlib.redirect_stderr(io.StringIO()) as errors:
                ih.install()
            pasted.assert_called_once_with()
            preflight.assert_called_once_with(address)
            download.assert_called_once_with()
            assert not errors.getvalue()
            assert events == ["daemon-reload", "start", "probe", "enable"]
            assert all(stat.S_IMODE((base / k).stat().st_mode) == 0o600 for k in ("config.json", "profile.txt", "receipt.json"))
            shown = ih.ownership().decode()
            assert all(secret not in shown and secret not in silent.getvalue() for secret in (upstream_id, upstream_pub))
            assert shown.strip() not in silent.getvalue()
            saved = "".join(p.read_text() for p in (base / "config.json", base / "receipt.json", service))
            assert all(value not in silent.getvalue() + shown + saved for value in (
                original, link.partition("#")[0], "synthetic export", *metadata))
            foreign.write_text("unrelated")
            assert "чужой юнит" in refused(ih.remove) and foreign.read_text() == "unrelated" and states["active"]
            foreign.unlink()
            ih.remove()
            assert events[-2:] == ["stop", "daemon-reload"] and not states["active"]
            assert not any(ih.lexists(p) for p in (base, service, wants))
            service.symlink_to(root / "missing")
            assert "существует" in refused(ih.install) and service.is_symlink()
            service.unlink()

            for values in product((None, "", "auto", "stream-one"), (None, "true"), (None, "100-1000"),
                                  (None, "", "{}", '{"mode":"stream-one"}', metadata["extra"])):
                query = urllib.parse.urlencode({k: v for k, v in zip(("mode", *metadata), values) if v is not None})
                export = original_query + ("&" + query if query else "") + "#synthetic export"
                assert ih.parse_link(export, install_input=True) == (address, relay)
            assert ih.parse_link(original_query + "&%6dode=%61uto", install_input=True) == (address, relay)
            assert ih.parse_link(original.replace(ih.FINLAND_IP, ih.SITE), install_input=True) == (ih.SITE, relay)
            assert ih.parse_link(original.ljust(4094), install_input=True) == (address, relay)
            for wrong in (original_query, original_query + "&mode=", link + " export",
                          link.partition("#")[0] + "&" + urllib.parse.urlencode(metadata)):
                refused(lambda: ih.parse_link(wrong))

            export_uri = original.partition("#")[0]
            bad_exports = [original_query + "&" + urllib.parse.urlencode({key: value}) for key, value in (
                ("mode", "stream-up"), ("support-x25519mlkem768", "True"), ("x_padding_bytes", "100-999"),
                ("extra", '{"mode":"auto"}'), ("extra", '{"mode": "stream-one"}'),
                ("extra", '{"mode":"stream-one","xPaddingBytes":"1-2"}'),
                ("extra", '{"mode":"stream-one","unknown":{}}'), ("unknown", ""),
            )] + [
                original_query + "&mode", original_query + "&mode=%6", original_query + "&mode=%FF",
                original_query + "&mode=auto" * 25, original.ljust(4095),
                original + "\t", original + "\n", original + "\x7f", original + "\u00a0",
                export_uri.replace("vless://", "vless://\r"),
                export_uri.replace(ih.FINLAND_IP, ih.IHOR_IP),
                export_uri.replace(f":{ih.FINLAND_PORT}?", ":443?"),
                export_uri.replace("type=xhttp", "type=grpc"), export_uri.replace("security=reality", "security=tls"),
                export_uri.replace(upstream_pub, "A" * 43), export_uri.replace("host=&", "host=evil%0Ahost.com&"),
                export_uri.replace("path=%2F", "path= %2F"), export_uri.replace("path=%2F", "path=%252F"),
                export_uri.replace(upstream_id, str(uuid.UUID(int=0))),
            ]
            duplicates = [original_query + "&mode=auto&%6dode=auto", export_uri + "&%65xtra=",
                          export_uri + "&%73upport-x25519mlkem768=true", export_uri + "&x%5fpadding_bytes=100-1000",
                          export_uri + "&%74ype=xhttp"]
            before = events[:]
            with patch.object(ih, "preflight_network") as net, patch.object(ih, "download_xray") as fetch:
                for wrong in bad_exports + duplicates:
                    with patch.object(ih, "terminal_prompt", return_value=wrong) as pasted:
                        err = refused(ih.install)
                    pasted.assert_called_once_with()
                    assert ih._stage is ih.Stage.INPUT and all(value not in err for value in (upstream_id, upstream_pub))
                    assert err.startswith("В ссылке Finland повторяются" if wrong in duplicates else "Не поддерживается")
                net.assert_not_called()
                fetch.assert_not_called()
            assert events == before and not states["active"] and not any(ih.lexists(p) for p in (base, service, wants))
            report_cli(root, link, events, probe)
        assert ih.trusted_directory is trust
        print("OK: один исходный экспорт, тот же relay и одна установка; строгий разбор и отказы до сетевых операций.")
        print("OK: mock systemd — старт → проба → enable; отказ пробы → stop/откат; remove и защита чужого drop-in/битой ссылки.")
        print("OK: локальные пины и стадии сети; CLI и изолированный Git: 14 веток с одним JSON, прерывания push/readback, неполное подтверждение и отсутствие ключа.")
        print("OK: четыре провокации SIGHUP — два финальных опроса, вход в откат и уборка успешной пробы; верный отчёт, без повторов и лишних эффектов.")
        print("OK: три дочерних CLI — SIGHUP после REPORT_OK, закрытый stdout/stderr, исходные коды 0/0/1.")
        print("OK: SIGHUP при выходе с отказом/ошибкой сохраняет результат; lock закрыт один раз до Git; обычная отмена работает в чужом except.")

    no_args = subprocess.run([os.environ.get("PYTHON", "/usr/bin/python3"), "-I", str(HERE / "ihor.py")],
                             capture_output=True, timeout=5, check=False)
    assert no_args.returncode == 2 and b"python3 -I /root/ihor.py" in no_args.stderr and not no_args.stdout
    print("OK: CLI принимает только явные команды; код выхода 2 без команды.")
    tty_check()
    print("OK: реальный локальный PTY не отразил введённую синтетическую строку.")


if __name__ == "__main__":
    run()
