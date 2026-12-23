#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Тесты бэкенда podkop_sub_service на заглушках (без роутера и сети).

Скрипт запускается как есть, с подменённым корнем (PODKOP_SUB_ROOT) и PATH
(PODKOP_SUB_PATH), где лежат заглушки uci, curl, podkop, pidof, logger, sleep.

Запуск: python3 -m unittest discover -s tests -p 'test_sync.py' -v
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.join(HERE, "..", "luci-app-podkop-sync", "root")
SERVICE = os.path.join(PKG, "usr", "libexec", "podkop_sub_service")
PARSER = os.path.join(PKG, "usr", "bin", "podkop_sync.py")

# ---- заглушка uci: JSON-хранилище с «неприменёнными» изменениями, как у настоящего ----
FAKE_UCI = r'''#!/usr/bin/env python3
import json, os, sys
DB, ST = os.environ["FAKE_UCI_DB"], os.environ["FAKE_UCI_DB"] + ".staged"
def load(p):
    try:
        with open(p, encoding="utf-8") as f: return json.load(f)
    except OSError: return {}
def save(p, d):
    with open(p, "w", encoding="utf-8") as f: json.dump(d, f, ensure_ascii=False)
args = [a for a in sys.argv[1:] if a != "-q"]
if not args: sys.exit(1)
cmd, rest = args[0], args[1:]
st = load(ST) if os.path.exists(ST) else load(DB)
def split(spec):
    key, eq, val = spec.partition("=")
    parts = key.split(".")
    return parts, (val if eq else None)
if cmd == "changes":
    if st.get(rest[0]) != load(DB).get(rest[0]): print("pending")
elif cmd == "show":
    parts, _ = split(rest[0])
    try: print(json.dumps(st[parts[0]][parts[1]], sort_keys=True))
    except KeyError: sys.exit(1)
elif cmd == "_sections":
    print(" ".join(k for k, v in st[rest[0]].items() if v.get(".type") == rest[1]))
elif cmd in ("get", "_list"):
    parts, _ = split(rest[0])
    try:
        v = st[parts[0]][parts[1]]
        if len(parts) == 3: v = v[parts[2]]
        else: v = v.get(".type", "section")
    except KeyError: sys.exit(1)
    if cmd == "_list":
        for x in (v if isinstance(v, list) else [v]): print(x)
    elif isinstance(v, list):
        # настоящий uci берёт элементы с пробелом в одинарные кавычки
        print(" ".join(("'%s'" % x) if " " in x else x for x in v))
    else: print(v)
elif cmd in ("set", "add_list"):
    parts, val = split(rest[0])
    if cmd == "add_list" and (os.path.exists(DB + ".fail_add") or any(ord(c) < 32 for c in val)):
        sys.exit(1)
    sec = st.setdefault(parts[0], {}).setdefault(parts[1], {})
    if len(parts) == 2: sec[".type"] = val
    elif cmd == "set": sec[parts[2]] = val
    else: sec.setdefault(parts[2], []).append(val)
    save(ST, st)
elif cmd == "delete":
    parts, _ = split(rest[0])
    try:
        if len(parts) == 2: del st[parts[0]][parts[1]]
        else: del st[parts[0]][parts[1]][parts[2]]
    except KeyError: sys.exit(1)
    save(ST, st)
elif cmd == "commit":
    if os.path.exists(DB + ".fail_commit"): sys.exit(1)
    db = load(DB); db[rest[0]] = st.get(rest[0], {}); save(DB, db)
    with open(DB + ".commits", "a") as f: f.write(rest[0] + "\n")
elif cmd == "revert":
    db = load(DB); st[rest[0]] = db.get(rest[0], {}); save(ST, st)
else: sys.exit(1)
'''

FUNCTIONS_SH = r'''# заглушка /lib/functions.sh поверх поддельного uci
config_load() { __PKG="$1"; }
config_get() {
	local __v
	if [ "$3" = TYPE ]; then
		__v="$(uci -q get "$__PKG.$2" 2>/dev/null)" || __v=""
	else
		__v="$(uci -q get "$__PKG.$2.$3" 2>/dev/null)" || __v=""
	fi
	[ -n "$__v" ] || __v="$4"
	eval "$1=\"\$__v\""
}
config_foreach() {
	local __sec
	for __sec in $(uci _sections "$__PKG" "$2"); do "$1" "$__sec"; done
}
config_list_foreach() {
	local __f="$PODKOP_SUB_ROOT/tmp/.cfl.$$" __l
	uci _list "$__PKG.$1.$2" > "$__f" 2>/dev/null
	while IFS= read -r __l; do "$3" "$__l"; done < "$__f"
	rm -f "$__f"
}
'''

CURL = r'''#!/bin/sh
# заглушка curl: http(s)://sub.test/NAME -> $STUB/subs/NAME, нет файла -> ошибка
echo "$*" >> "$STUB/curl.log"
[ -f "$STUB/net_down" ] && exit 6
out=""; url=""
while [ $# -gt 0 ]; do
	case "$1" in
		-o) out="$2"; shift ;;
		--) url="$2"; shift ;;
	esac
	shift
done
f="$STUB/subs/$(basename "$url")"
[ -f "$f" ] || exit 22
# повторные скачивания первой подписки (sample_2..4): свой вариант ответа, если он задан —
# так тесты изображают панель, которая каждый раз выдаёт другие SNI
case "$(basename "$out")" in
	sample_*) k="${out##*sample_}"; k="${k%.txt}"; [ -f "$f.s$k" ] && { cp "$f.s$k" "$out"; exit 0; } ;;
esac
cp "$f" "$out"
'''

JSONFILTER = r'''#!/usr/bin/env python3
# заглушка jsonfilter: -i FILE -e '@.a.b.c'
import json, sys
a = sys.argv[1:]
try:
    v = json.load(open(a[a.index("-i") + 1], encoding="utf-8") if "-i" in a else sys.stdin)
    for k in a[a.index("-e") + 1].lstrip("@.").split("."):
        v = v[k]
    print(json.dumps(v) if isinstance(v, bool) else v)
except (OSError, ValueError, KeyError, TypeError):
    sys.exit(1)
'''

N1 = ("vless://11111111-2222-4333-8444-555555555555@n1.example.net:443?encryption=none"
      "&fp=firefox&pbk=PBK_ONE&security=reality&sid=aa11&sni=www.example.com&type=tcp#%D0%9E%D0%B4%D0%B8%D0%BD")
N2 = ("vless://11111111-2222-4333-8444-555555555555@n2.example.net:443?encryption=none"
      "&fp=firefox&pbk=PBK_TWO&security=reality&sid=bb22&sni=www.example.org&type=tcp#%D0%94%D0%B2%D0%B0")
STUB_NODE = "vless://11111111-2222-4333-8444-555555555555@0.0.0.0:1?type=tcp&security=none#App%20not%20supported"
# нода, на которой заглушка podkop не поднимается
BAD_NODE = "vless://11111111-2222-4333-8444-555555555555@bad.example.net:443?type=tcp&security=none&x=BADNODE#Bad"


class SyncEnv(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.stub = os.path.join(self.root, "stub")
        for d in ("lib", "tmp", "etc/init.d", "etc/crontabs", "etc/sing-box", "usr/bin", "stub/bin", "stub/subs"):
            os.makedirs(os.path.join(self.root, d))
        shutil.copy(PARSER, os.path.join(self.root, "usr", "bin", "podkop_sync.py"))
        with open(os.path.join(self.root, "lib", "functions.sh"), "w") as f:
            f.write(FUNCTIONS_SH)
        b = os.path.join(self.stub, "bin")
        self._script(os.path.join(b, "uci"), FAKE_UCI.replace("#!/usr/bin/env python3", "#!" + sys.executable))
        self._script(os.path.join(b, "curl"), CURL)
        self._script(os.path.join(b, "jsonfilter"), JSONFILTER.replace("#!/usr/bin/env python3", "#!" + sys.executable))
        # конфиг sing-box с адресом Clash API; сам ответ API (stub/subs/proxies) кладут только тесты закрепления
        with open(os.path.join(self.root, "etc", "sing-box", "config.json"), "w") as f:
            json.dump({"experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}}}, f)
        # заглушка podkop: отдаёт features/версию; reload падает, если в списке есть «плохая» нода
        # (как настоящий: сначала останавливается, потом обнаруживает, что конфиг не собрать)
        self._script(os.path.join(b, "podkop"),
                     '#!/bin/sh\n'
                     'case "$1" in\n'
                     '  get_sing_box_features) cat "$STUB/features" 2>/dev/null || echo "[]"; exit 0 ;;\n'
                     '  show_version) cat "$STUB/version" 2>/dev/null || echo "v0.7.23"; exit 0 ;;\n'
                     'esac\n'
                     'echo "$*" >> "$STUB/podkop.log"\n'
                     '[ -f "$STUB/podkop_fail" ] && exit 1\n'
                     'if uci -q get podkop.main.urltest_proxy_links | grep -q "BADNODE\\|[?&]type=xhttp"; then\n'
                     '  [ -f "$STUB/xhttp_ok" ] && ! uci -q get podkop.main.urltest_proxy_links | grep -q BADNODE && exit 0\n'
                     '  touch "$STUB/singbox_dead"\n'
                     '  echo "podkop: [fatal] The xhttp transport is not supported by the installed sing-box. Aborted." >> "$STUB/syslog"\n'
                     '  echo "podkop: [fatal] Sing-box configuration /tmp/tmp.X is invalid. Aborted." >> "$STUB/syslog"\n'
                     '  [ -f "$STUB/term_parent" ] && kill -TERM $PPID\n'
                     '  exit 1\n'
                     'fi\n'
                     'rm -f "$STUB/singbox_dead"\nexit 0\n')
        # «системный лог»: туда пишут заглушки logger и podkop; в начале — старая, не относящаяся к делу fatal-строка
        with open(os.path.join(self.stub, "syslog"), "w") as f:
            f.write("podkop: [fatal] OLD unrelated failure from yesterday\n")
        self._script(os.path.join(b, "logread"), '#!/bin/sh\ncat "$STUB/syslog"\n')
        self._script(os.path.join(b, "pidof"),
                     '#!/bin/sh\n[ -f "$STUB/no_singbox" ] && exit 1\n[ -f "$STUB/singbox_dead" ] && exit 1\n'
                     '[ -f "$STUB/singbox_flapping" ] && { date +%N%s; exit 0; }\necho 4242\nexit 0\n')
        self._script(os.path.join(b, "sleep"), "#!/bin/sh\nexit 0\n")
        # DNS роутера: по умолчанию отвечает поддельным адресом sing-box, как при работающем podkop
        self._script(os.path.join(b, "nslookup"),
                     '#!/bin/sh\necho "$*" >> "$STUB/nslookup.log"\n[ -f "$STUB/dns_dead" ] && exit 1\n'
                     'echo "Server: 127.0.0.1"; echo "Address: 127.0.0.1:53"; echo; echo "Name: fakeip.podkop.fyi"\n'
                     'if [ -f "$STUB/dns_real" ]; then echo "Address: 93.184.216.34"; else echo "Address: 198.18.0.7"; fi\n')
        self._script(os.path.join(b, "logger"), '#!/bin/sh\necho "$*" >> "$STUB/syslog"\n')
        # init-скрипт podkop: «restart» настраивает dnsmasq на sing-box, как настоящий `podkop start`
        self._script(os.path.join(self.root, "etc", "init.d", "podkop"),
                     '#!/bin/sh\n[ "$1" = enabled ] && { [ -f "$STUB/podkop_disabled" ] && exit 1; exit 0; }\n'
                     'echo "$1" >> "$STUB/initd.log"\n'
                     '[ "$1" = restart ] && [ ! -f "$STUB/restart_no_dns" ] && '
                     '{ uci set "dhcp.@dnsmasq[0].server=127.0.0.42"; uci commit dhcp; }\nexit 0\n')
        self._script(os.path.join(self.root, "etc", "init.d", "cron"),
                     '#!/bin/sh\necho "$1" >> "$STUB/cron.log"\n')
        # Заглушка пробной сборки (настоящая подключает /usr/bin/podkop и проверяется на роутере).
        # По умолчанию «недоступна» (код 3), чтобы прежние тесты проверяли путь с откатом.
        os.makedirs(os.path.join(self.root, "usr", "libexec"))
        self._script(os.path.join(self.root, "usr", "libexec", "podkop_sub_dryrun"),
                     '#!/bin/sh\necho "$1 $4" >> "$STUB/dryrun.log"\n[ -f "$STUB/preflight_on" ] || exit 3\n'
                     'if grep -q "BADNODE" "$2"; then echo "[info] building" > "$3.log"; '
                     'echo "[fatal] Node bad.example.net is not acceptable. Aborted." >> "$3.log"; exit 1; fi\nexit 0\n')
        self.db = os.path.join(self.root, "uci.json")
        self.env = dict(os.environ, PODKOP_SUB_ROOT=self.root, STUB=self.stub, FAKE_UCI_DB=self.db,
                        PODKOP_SUB_PATH=os.pathsep.join(
                            [b, os.path.dirname(sys.executable), "/usr/bin", "/bin", "/usr/sbin", "/sbin"]))
        self.write_db({
            "podkop": {"main": {".type": "section", "proxy_config_type": "urltest"}},
            "podkop_sub": {"config": {".type": "podkop_sub", "enabled": "1", "section": "main",
                                      "preserve_manual": "1", "cron": "24", "hy2": "0",
                                      "url": ["https://sub.test/one"]}},
        })
        self.sub("one", N1 + "\n" + N2 + "\n")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    # ---- помощники ----
    def _script(self, path, body):
        with open(path, "w", encoding="utf-8") as f:
            f.write(body)
        os.chmod(path, 0o755)

    def write_db(self, data):
        # как на работающем роутере: podkop направил dnsmasq на sing-box
        data.setdefault("dhcp", {"@dnsmasq[0]": {".type": "dnsmasq", "server": ["127.0.0.42"]}})
        with open(self.db, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        if os.path.exists(self.db + ".staged"):
            os.remove(self.db + ".staged")

    def read_db(self):
        with open(self.db, encoding="utf-8") as f:
            return json.load(f)

    def set_opt(self, pkg, sec, opt, val):
        d = self.read_db()
        d[pkg][sec][opt] = val
        self.write_db(d)

    auto_noise = False

    def sub(self, name, text, noisy=None):
        """Задать ответ подписки. noisy=True: при повторных скачиваниях панель выдаёт другие SNI
        (как 3x-ui со списком из нескольких имён); False: всегда один и тот же ответ."""
        import re
        base = os.path.join(self.stub, "subs", name)
        with open(base, "w", encoding="utf-8") as f:
            f.write(text)
        noisy = self.auto_noise if noisy is None else noisy
        for k in (2, 3, 4):
            if noisy:
                with open("%s.s%d" % (base, k), "w", encoding="utf-8") as f:
                    f.write(re.sub(r"sni=([^&#\n]+)", lambda m: "sni=r%d.%s" % (k, m.group(1)), text))
            elif os.path.exists("%s.s%d" % (base, k)):
                os.remove("%s.s%d" % (base, k))

    def flag(self, name, on=True):
        p = os.path.join(self.stub, name)
        if on:
            open(p, "w").close()
        elif os.path.exists(p):
            os.remove(p)

    def run_svc(self, *args):
        return subprocess.run(["sh", SERVICE] + list(args), env=self.env, capture_output=True,
                              text=True, timeout=60)

    def sync(self):
        return self.run_svc("sync").returncode

    def links(self):
        return self.read_db()["podkop"]["main"].get("urltest_proxy_links", [])

    def status(self):
        c = self.read_db()["podkop_sub"]["config"]
        return c.get("last_status"), c.get("last_message", "")

    def health(self, **delays):
        """Ответ Clash API: health(**{"main-1-out": 120, "main-2-out": None}); None = нода не работает."""
        proxies = {tag: {"type": "VLESS", "history": ([{"time": "t", "delay": d}] if d else [])}
                   for tag, d in delays.items()}
        self.sub("proxies", json.dumps({"proxies": proxies}))

    def log(self, name):
        p = os.path.join(self.stub, name)
        if not os.path.exists(p):
            return []
        with open(p, encoding="utf-8") as f:
            return f.read().splitlines()

    def reloads(self):
        return self.log("podkop.log").count("reload")

    def podkop_commits(self):
        p = self.db + ".commits"
        if not os.path.exists(p):
            return 0
        with open(p) as f:
            return f.read().split().count("podkop")


class SyncTests(SyncEnv):
    def test_first_sync_writes_and_reloads(self):
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, N2])
        self.assertEqual(self.reloads(), 1)
        st, msg = self.status()
        self.assertEqual(st, "ok")
        self.assertIn("#1=2", msg)
        self.assertIn("Podkop перезапущен", msg)
        with open(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main")) as f:
            self.assertEqual(f.read().split(), [N1, N2])
        self.assertFalse(os.path.exists(os.path.join(self.root, "tmp", "podkop_sub.lock")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "tmp", "podkop_sub")))

    def test_unchanged_list_does_not_touch_podkop(self):
        self.sync()
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.reloads(), 1, "без изменений podkop не перезапускается")
        self.assertEqual(self.podkop_commits(), 1, "и конфиг podkop не переписывается")
        self.assertIn("Без изменений", self.status()[1])
        self.assertEqual(self.status()[0], "ok")

    def test_changed_public_key_reloads(self):
        """Имя и адрес ноды прежние, сменился только публичный ключ — это изменение."""
        self.sync()
        self.sub("one", N1.replace("PBK_ONE", "PBK_NEW") + "\n" + N2 + "\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.reloads(), 2)
        self.assertIn("pbk=PBK_NEW", self.links()[0])
        self.assertEqual(len(self.links()), 2)

    def test_changed_sni_and_short_id_reload(self):
        self.sync()
        self.sub("one", N1.replace("sni=www.example.com", "sni=cdn.example.com") + "\n" + N2 + "\n")
        self.sync()
        self.assertEqual(self.reloads(), 2)
        self.sub("one", N1.replace("sni=www.example.com", "sni=cdn.example.com") + "\n"
                 + N2.replace("sid=bb22", "sid=cc33") + "\n")
        self.sync()
        self.assertEqual(self.reloads(), 3)
        self.assertIn("sid=cc33", self.links()[1])

    def test_rename_only_updates_config_without_reload(self):
        self.sync()
        renamed = N1.split("#")[0] + "#Renamed"
        self.sub("one", renamed + "\n" + N2 + "\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [renamed, N2])
        self.assertEqual(self.reloads(), 1, "podkop имя ноды не использует")
        self.assertIn("только имена или порядок", self.status()[1])

    def test_reorder_only_does_not_reload(self):
        self.sync()
        self.sub("one", N2 + "\n" + N1 + "\n")
        self.sync()
        self.assertEqual(self.links(), [N2, N1])
        self.assertEqual(self.reloads(), 1)

    def test_download_failure_keeps_config(self):
        self.sync()
        os.remove(os.path.join(self.stub, "subs", "one"))
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N1, N2])
        self.assertEqual(self.reloads(), 1)
        st, msg = self.status()
        self.assertEqual(st, "error")
        self.assertIn("конфиг не изменён", msg)

    def test_one_of_two_subscriptions_failing_keeps_config(self):
        self.set_opt("podkop_sub", "config", "url", ["https://sub.test/one", "https://sub.test/two"])
        n3 = N2.replace("n2.example.net", "n3.example.net").split("#")[0] + "#Three"
        self.sub("two", n3 + "\n")
        self.sync()
        self.assertEqual(self.links(), [N1, N2, n3])
        os.remove(os.path.join(self.stub, "subs", "two"))
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N1, N2, n3], "ноды недоступной подписки не удаляются")
        self.assertIn("#2=нет_сети", self.status()[1])

    def test_panel_stub_does_not_replace_nodes(self):
        self.sync()
        self.sub("one", STUB_NODE + "\n")
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N1, N2])
        self.assertEqual(self.status()[0], "error")

    def test_external_node_with_space_survives_intact(self):
        ext = "vless://ext@ext.example.net:443?type=tcp#My Node"
        d = self.read_db()
        d["podkop"]["main"]["urltest_proxy_links"] = [ext]
        self.write_db(d)
        self.sync()
        self.sync()
        self.assertEqual(self.links(), [ext, N1, N2], "ссылка с пробелом не рвётся на куски")

    def test_three_kinds_of_nodes_and_their_order(self):
        """Внешние (добавлены прямо в podkop) -> ручные из поля плагина -> подписка."""
        ext = "vless://ext@ext.example.net:443?type=tcp#external"
        man = "vless://m@manual.example.net:443?type=tcp#manual"
        d = self.read_db()
        d["podkop"]["main"]["urltest_proxy_links"] = [ext]
        d["podkop_sub"]["config"]["manual_nodes"] = man + "\nне ссылка\n"
        self.write_db(d)
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [ext, man, N1, N2])
        self.assertIn("вручную: 1, внешних: 1, всего: 4", self.status()[1])
        # подписка сократилась: уходит только её нода, внешняя и ручная на месте
        self.sub("one", N1 + "\n")
        self.sync()
        self.assertEqual(self.links(), [ext, man, N1])
        # ручную убрали из поля: она удаляется, внешняя остаётся
        self.set_opt("podkop_sub", "config", "manual_nodes", "")
        self.sync()
        self.assertEqual(self.links(), [ext, N1])

    def test_preserve_off_removes_external_nodes(self):
        ext = "vless://ext@ext.example.net:443?type=tcp#external"
        d = self.read_db()
        d["podkop"]["main"]["urltest_proxy_links"] = [ext]
        d["podkop_sub"]["config"]["preserve_manual"] = "0"
        self.write_db(d)
        self.sync()
        self.assertEqual(self.links(), [N1, N2])

    def test_node_moved_from_external_to_manual_field_is_owned_by_plugin(self):
        """Список в podkop не меняется, но нода теперь «наша»: после удаления из поля она должна уйти."""
        man = "vless://m@manual.example.net:443?type=tcp#manual"
        d = self.read_db()
        d["podkop"]["main"]["urltest_proxy_links"] = [man]     # сначала добавлена прямо в podkop
        self.write_db(d)
        self.sync()
        self.assertEqual(self.links(), [man, N1, N2])
        self.set_opt("podkop_sub", "config", "manual_nodes", man)   # перенесли в поле плагина
        self.sync()
        self.assertEqual(self.links(), [man, N1, N2])
        self.assertEqual(self.reloads(), 1, "набор нод тот же — перезапуска нет")
        self.set_opt("podkop_sub", "config", "manual_nodes", "")    # и убрали из поля
        self.sync()
        self.assertEqual(self.links(), [N1, N2])

    def test_default_presets_independent_and_custom(self):
        def link(i, name):
            return N1.split("#")[0].replace(":443", ":" + str(4400 + i)) + "#" + name

        names = ["🇷🇺 A", "рОССия", "БС-7", "Обходы белых списков", "Белые списки", "ManualRule"]
        self.sub("one", "\n".join([N1] + [link(i, name) for i, name in enumerate(names)]))
        self.set_opt("podkop_sub", "config", "exclude_names", "manualrule")
        for mode, count in [(None, 1), ("ru", 4), ("bs", 3), ("none", 6), ("both", 1)]:
            if mode:
                self.set_opt("podkop_sub", "config", "exclude_presets", mode)
            self.assertEqual(self.sync(), 0, self.status())
            self.assertEqual(len(self.links()), count, mode)
            self.assertIn(N1, self.links())
            self.assertNotIn("ManualRule", "".join(self.links()))

    def test_exclude_before_dedup_and_empty_guard(self):
        twin = N1.split("#")[0] + "#A"
        self.sub("one", twin + "\n" + N1 + "\n" + N2)
        self.set_opt("podkop_sub", "config", "exclude_names", "  аБв  \n a \n дВа\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1])
        stats = json.loads(self.read_db()["podkop_sub"]["config"]["last_stats"])
        self.assertEqual(stats["excluded_names"], [N2.split("#")[1]])
        self.assertEqual(stats["protocols"]["vless"]["excluded"], 1)
        self.assertEqual(stats["protocols"]["vless"]["duplicates"], 1)
        self.set_opt("podkop_sub", "config", "exclude_names", "А\na\nодин")
        self.assertNotEqual(self.sync(), 0)
        self.assertIn("исключены", self.status()[1])
        self.assertEqual((self.links(), self.reloads()), ([N1], 1))

    def test_exclusions_leave_manual_and_external_alone(self):
        external = N1.replace(":443", ":9443")
        self.set_opt("podkop", "main", "urltest_proxy_links", [external])
        self.set_opt("podkop_sub", "config", "manual_nodes", N1)
        self.set_opt("podkop_sub", "config", "exclude_names", "один")
        self.assertEqual(self.sync(), 0)
        self.assertCountEqual(self.links(), [N1, N2, external])

    def test_deduplicate_option(self):
        twin = N1.split("#")[0] + "#Twin"
        self.sub("one", N1 + "\n" + twin + "\n")
        self.sync()
        self.assertEqual(len(self.links()), 1, "дубликат сервера убран")
        self.set_opt("podkop_sub", "config", "deduplicate", "0")
        self.sync()
        self.assertEqual(len(self.links()), 2)

    def test_user_agent_is_passed_to_curl(self):
        self.set_opt("podkop_sub", "config", "user_agent", "Happ/1.60.0")
        self.sync()
        self.assertIn("-A Happ/1.60.0", self.log("curl.log")[0])

    def test_other_section_is_targeted(self):
        d = self.read_db()
        d["podkop"]["second"] = {".type": "section", "proxy_config_type": "urltest"}
        d["podkop_sub"]["config"]["section"] = "second"
        self.write_db(d)
        self.sync()
        self.assertEqual(self.read_db()["podkop"]["second"]["urltest_proxy_links"], [N1, N2])
        self.assertEqual(self.links(), [])
        d = self.read_db()
        d["podkop_sub"]["config"]["section"] = "missing"
        self.write_db(d)
        self.assertEqual(self.sync(), 1)
        self.assertIn("не найдена", self.status()[1])

    def test_empty_result_is_never_written(self):
        self.sync()
        self.set_opt("podkop_sub", "config", "url", [])
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N1, N2], "пустой список в podkop не пишется")
        self.assertEqual(self.reloads(), 1)
        self.assertIn("пуст", self.status()[1])

    def test_no_subscription_keeps_manual_nodes(self):
        self.sync()
        self.set_opt("podkop_sub", "config", "url", [])
        man = "vless://m@manual.example.net:443?type=tcp#manual"
        self.set_opt("podkop_sub", "config", "manual_nodes", man)
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [man])
        self.assertEqual(self.reloads(), 2)

    def test_lock_blocks_parallel_run_and_stale_lock_is_ignored(self):
        lock = os.path.join(self.root, "tmp", "podkop_sub.lock")
        os.mkdir(lock)
        with open(os.path.join(lock, "pid"), "w") as f:
            f.write(str(os.getpid()))          # живой процесс: блокировка занята
        self.assertEqual(self.sync(), 2)
        self.assertEqual(self.links(), [])
        self.assertTrue(os.path.isdir(lock), "чужую блокировку не снимаем")
        p = subprocess.Popen(["true"])
        p.wait()
        with open(os.path.join(lock, "pid"), "w") as f:
            f.write(str(p.pid))                # процесс уже умер: блокировка брошена
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, N2])
        self.assertFalse(os.path.exists(lock))

    def test_disabled_podkop_is_not_started(self):
        self.flag("podkop_disabled")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, N2])
        self.assertEqual(self.reloads(), 0)
        self.assertIn("Podkop выключен", self.status()[1])

    def test_non_urltest_section_stops_before_download(self):
        """Секция не в URLTest: подписку не качаем, podkop не трогаем, сразу говорим, что делать."""
        self.set_opt("podkop", "main", "proxy_config_type", "url")
        self.set_opt("podkop", "main", "urltest_proxy_links", [N1])
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.log("curl.log"), [], "подписка не скачивалась")
        self.assertEqual(self.reloads(), 0)
        self.assertEqual(self.podkop_commits(), 0)
        self.assertEqual(self.links(), [N1])
        self.assertEqual(self.read_db()["podkop"]["main"]["proxy_config_type"], "url")
        st, msg = self.status()
        self.assertEqual(st, "error")
        self.assertIn("URLTest", msg)
        self.assertIn("«url»", msg)

    def test_unset_mode_without_consent_stops(self):
        d = self.read_db(); del d["podkop"]["main"]["proxy_config_type"]; self.write_db(d)
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.log("curl.log"), [])
        self.assertIn("не задан", self.status()[1])

    def test_switch_to_urltest_with_consent(self):
        self.set_opt("podkop", "main", "proxy_config_type", "url")
        r = self.run_svc("sync", "force", "urltest")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read_db()["podkop"]["main"]["proxy_config_type"], "urltest")
        self.assertEqual(self.links(), [N1, N2])
        self.assertEqual(self.reloads(), 1)
        self.assertEqual(self.podkop_commits(), 1, "режим и ноды — одним commit")
        st, msg = self.status()
        self.assertEqual(st, "ok")
        self.assertIn("переведена в режим URLTest", msg)

    def test_switch_from_unset_mode(self):
        d = self.read_db(); del d["podkop"]["main"]["proxy_config_type"]; self.write_db(d)
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 0)
        self.assertEqual(self.read_db()["podkop"]["main"]["proxy_config_type"], "urltest")
        self.assertEqual(self.links(), [N1, N2])

    def test_switch_with_same_list_still_applies(self):
        """Ноды уже записаны (например, прежней версией), режим не тот — переключаем и перезапускаем."""
        self.set_opt("podkop", "main", "proxy_config_type", "url")
        self.set_opt("podkop", "main", "urltest_proxy_links", [N1, N2])
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 0)
        self.assertEqual(self.read_db()["podkop"]["main"]["proxy_config_type"], "urltest")
        self.assertEqual(self.reloads(), 1)
        self.assertIn("переведена в режим URLTest", self.status()[1])

    def test_switch_rolls_back_mode_with_list(self):
        """Podkop не поднялся на новых нодах — вернуть и прежний список, и прежний режим."""
        self.set_opt("podkop", "main", "proxy_config_type", "url")
        self.set_opt("podkop", "main", "urltest_proxy_links", [N1])
        self.sub("one", N1 + "\n" + BAD_NODE + "\n")
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 1)
        main = self.read_db()["podkop"]["main"]
        self.assertEqual(main["proxy_config_type"], "url")
        self.assertEqual(main["urltest_proxy_links"], [N1])
        st, msg = self.status()
        self.assertEqual(st, "error")
        self.assertIn("возвращён прежний (url)", msg)

    def test_switch_rollback_removes_mode_that_was_unset(self):
        d = self.read_db(); del d["podkop"]["main"]["proxy_config_type"]
        d["podkop"]["main"]["urltest_proxy_links"] = [N1]; self.write_db(d)
        self.sub("one", N1 + "\n" + BAD_NODE + "\n")
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 1)
        main = self.read_db()["podkop"]["main"]
        self.assertNotIn("proxy_config_type", main)
        self.assertEqual(main["urltest_proxy_links"], [N1])

    def test_switch_preflight_checks_new_mode(self):
        """Пробная сборка при переключении — в режиме URLTest; отказ ничего не меняет."""
        self.set_opt("podkop", "main", "proxy_config_type", "url")
        self.set_opt("podkop", "main", "urltest_proxy_links", [N1])
        self.flag("preflight_on")
        self.sub("one", N1 + "\n" + BAD_NODE + "\n")
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 1)
        self.assertEqual(self.log("dryrun.log"), ["main urltest"])
        main = self.read_db()["podkop"]["main"]
        self.assertEqual(main["proxy_config_type"], "url")
        self.assertEqual(main["urltest_proxy_links"], [N1])
        self.assertEqual(self.reloads(), 0)
        self.assertIn("список НЕ изменён", self.status()[1])

    def test_switch_with_disabled_podkop_is_checked_but_not_started(self):
        self.set_opt("podkop", "main", "proxy_config_type", "url")
        self.flag("podkop_disabled")
        self.flag("preflight_on")
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 0)
        self.assertEqual(self.log("dryrun.log"), ["main urltest"], "режим проверяется и у выключенного")
        self.assertEqual(self.read_db()["podkop"]["main"]["proxy_config_type"], "urltest")
        self.assertEqual(self.reloads(), 0)
        self.assertIn("Podkop выключен", self.status()[1])

    def test_switch_with_stopped_podkop_does_not_start_it(self):
        self.set_opt("podkop", "main", "proxy_config_type", "url")
        self.flag("no_singbox")
        self.set_opt("dhcp", "@dnsmasq[0]", "server", ["192.0.2.53"])   # DNS возвращён провайдеру
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 0)
        self.assertEqual(self.read_db()["podkop"]["main"]["proxy_config_type"], "urltest")
        self.assertEqual(self.reloads(), 0)
        self.assertEqual(self.log("initd.log"), [])
        self.assertIn("Podkop остановлен — список записан", self.status()[1])

    def test_switch_rollback_with_empty_previous_list(self):
        """Прежних нод не было: возвращается режим, набор не запоминается как отвергнутый."""
        self.set_opt("podkop", "main", "proxy_config_type", "url")
        self.sub("one", BAD_NODE + "\n")
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 1)
        main = self.read_db()["podkop"]["main"]
        self.assertEqual(main["proxy_config_type"], "url")
        self.assertEqual(main.get("urltest_proxy_links", []), [])
        msg = self.status()[1]
        self.assertIn("возвращён прежний режим", msg)
        self.assertNotIn("список (0)", msg)
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main.rejected")))

    def test_non_proxy_section_is_never_switched(self):
        self.set_opt("podkop", "main", "proxy_config_type", "url")
        self.set_opt("podkop", "main", "connection_type", "vpn")
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 1)
        self.assertEqual(self.log("curl.log"), [])
        self.assertEqual(self.read_db()["podkop"]["main"]["proxy_config_type"], "url")
        self.assertIn("не в режиме прокси", self.status()[1])

    def test_urltest_flag_is_harmless_for_urltest_section(self):
        self.assertEqual(self.run_svc("sync", "force", "urltest").returncode, 0)
        self.assertNotIn("переведена", self.status()[1])
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.reloads(), 1)

    def test_failed_reload_is_reported(self):
        self.flag("podkop_fail")
        self.assertEqual(self.sync(), 1)
        st, msg = self.status()
        self.assertEqual(st, "error")
        self.assertIn("podkop не запустился", msg)

    def test_singbox_not_running_after_reload_is_reported(self):
        self.flag("no_singbox")
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.status()[0], "error")

    def test_bad_urls_never_reach_curl(self):
        for bad in ("-o/etc/passwd", "file:///etc/passwd", "ftp://sub.test/one", "--config=/tmp/x"):
            self.set_opt("podkop_sub", "config", "url", [bad])
            self.assertEqual(self.sync(), 1, bad)
            self.assertEqual(self.log("curl.log"), [], bad)
            self.assertIn("плохой_URL", self.status()[1])
        self.assertEqual(self.links(), [])

    def test_curl_is_called_safely_and_url_not_logged(self):
        self.set_opt("podkop_sub", "config", "url", ["https://sub.test/one?token=SECRET"])
        self.sub("one?token=SECRET", N1 + "\n")
        self.assertEqual(self.sync(), 0)
        line = self.log("curl.log")[0]
        self.assertIn("--proto =http,https", line)
        self.assertIn("--max-filesize", line)
        self.assertIn(" -- https://sub.test/one?token=SECRET", line)
        os.remove(os.path.join(self.stub, "subs", "one?token=SECRET"))
        self.sync()
        self.assertNotIn("SECRET", "\n".join(self.log("syslog")))
        self.assertNotIn("SECRET", self.status()[1])

    def test_commit_failure_reverts(self):
        self.sync()
        self.sub("one", N1 + "\n")
        open(self.db + ".fail_commit", "w").close()
        self.assertEqual(self.sync(), 1)
        os.remove(self.db + ".fail_commit")
        self.assertEqual(self.links(), [N1, N2])
        self.assertEqual(self.reloads(), 1)
        self.assertEqual(self.sync(), 0, "после сбоя следующая синхронизация проходит")
        self.assertEqual(self.links(), [N1])

    def test_add_list_failure_reverts(self):
        self.sync()
        self.sub("one", N1 + "\n")
        open(self.db + ".fail_add", "w").close()
        self.assertEqual(self.sync(), 1)
        os.remove(self.db + ".fail_add")
        self.assertEqual(self.links(), [N1, N2])
        self.assertEqual(self.reloads(), 1)

    def test_malicious_subscription_content_is_dropped(self):
        evil = ("vless://u@<img/src=x/onerror=alert(1)>:443?type=tcp#x\n"
                "vless://u@a b:443?type=tcp#y\n"
                "vless://u@[2001:db8::1]:443?type=tcp#v6\n" + N1 + "\n")
        self.sub("one", evil)
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1])

    def test_status_hides_shared_vless_hy2_credentials(self):
        links = ["vless://shared@n.example.net:443?pbk=keydata&security=reality&type=grpc&sid=secret#A",
                 "hy2://shared@h.example.net:443?alpn=h3&sni=s.example.net#B"]
        self.set_opt("podkop", "main", "urltest_proxy_links", links)
        out = self.run_svc("status").stdout
        self.assertNotIn("shared", out)
        self.assertEqual(json.loads(out)["nodes"], [
            "vless://hidden@n.example.net:443?security=reality&type=grpc#A",
            "hy2://hidden@h.example.net:443#B"])
        self.assertEqual(self.links(), links)

    def test_status_json_is_valid(self):
        d = self.read_db()
        d["podkop"]["main"]["urltest_proxy_links"] = [
            'vless://e@e.example.net:443?type=tcp#quo"te\\back', "ss://not-vless@h:1#x", N1]
        d["podkop_sub"]["config"]["last_update"] = "not-a-number"
        d["podkop_sub"]["config"]["last_message"] = 'he said "hi"'
        self.write_db(d)
        out = self.run_svc("status").stdout
        st = json.loads(out)
        self.assertEqual(st["count"], 2)
        self.assertEqual(st["last_update"], 0)
        self.assertEqual(st["nodes"][0], 'vless://hidden@e.example.net:443?type=tcp#quo"te\\back')
        self.assertEqual(st["message"], 'he said "hi"')


class StickyTests(SyncEnv):
    """Подписка (3x-ui) каждый раз выдаёт случайные SNI и short id из списков ноды."""
    N1_ROLLED = N1.replace("sni=www.example.com", "sni=other.example.com").replace("sid=aa11", "sid=ff99")
    N2_ROLLED = N2.replace("sid=bb22", "sid=ee88")
    auto_noise = True       # в этих тестах панель при каждом скачивании выдаёт другой SNI

    def test_working_nodes_keep_sni_and_short_id(self):
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95})
        for _ in range(3):
            self.sub("one", self.N1_ROLLED + "\n" + self.N2_ROLLED + "\n")
            self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, N2], "у работающих нод ссылки прежние")
        self.assertEqual(self.reloads(), 1, "podkop не перезапускается")
        self.assertEqual(self.podkop_commits(), 1)
        st, msg = self.status()
        self.assertEqual(st, "ok")
        self.assertIn("Без изменений", msg)
        self.assertIn("сохранены у работающих: 2", msg)

    def test_server_listed_twice_does_not_grow_the_list(self):
        """Как у Liberty: один сервер приходит и отдельной строкой, и в «авто»-группе,
        а SNI/short id при каждом скачивании случайные. Список не должен расти и меняться."""
        def fetch(n):
            a = N1.replace("sni=www.example.com", "sni=r%d.example.com" % n).replace("sid=aa11", "sid=%04d" % n)
            return a.split("#")[0] + "#Auto\n" + a.split("#")[0] + "#Poland\n" + N2 + "\n"
        self.sub("one", fetch(1))
        self.assertEqual(self.sync(), 0)
        first = self.links()
        self.assertEqual(len(first), 2, "две копии одного сервера — одна нода")
        self.health(**{"main-1-out": 120, "main-2-out": 95})
        for n in (2, 3, 4):
            self.sub("one", fetch(n))
            self.assertEqual(self.sync(), 0)
            self.assertEqual(self.links(), first, "повторное скачивание с другими SNI ничего не меняет")
        self.assertEqual(self.reloads(), 1)
        self.assertIn("Без изменений", self.status()[1])

        stats = json.loads(json.loads(self.run_svc("status").stdout)["stats"])
        self.assertEqual(stats["pinned"], 2)
        self.assertEqual(stats["protocols"]["vless"]["duplicates"], 1)
        self.assertIn("сохранены у работающих: 2", self.status()[1])

    def test_broken_node_gets_fresh_values(self):
        """На сервере убрали имя — нода встала: ей берём свежие SNI/short id, рабочую не трогаем."""
        self.sync()
        self.health(**{"main-1-out": None, "main-2-out": 95})
        self.sub("one", self.N1_ROLLED + "\n" + self.N2_ROLLED + "\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [self.N1_ROLLED, N2])
        self.assertEqual(self.reloads(), 2)
        self.assertIn("сохранены у работающих: 1", self.status()[1])

    def test_dead_node_is_refreshed_once_then_left_alone(self):
        """Лежащая нода не должна менять список при каждой синхронизации."""
        self.sync()
        self.health(**{"main-1-out": None, "main-2-out": 95})
        self.sub("one", self.N1_ROLLED + "\n" + N2 + "\n")
        self.assertEqual(self.sync(), 0)                       # первая попытка вылечить: свежие значения
        self.assertEqual(self.links(), [self.N1_ROLLED, N2])
        self.assertEqual(self.reloads(), 2)
        self.assertIn("не отвечают: 1", self.status()[1])
        again = self.N1_ROLLED.replace("sni=other.example.com", "sni=third.example.com").replace("sid=ff99", "sid=1234")
        for _ in range(3):                                     # нода всё ещё лежит, панель выдаёт всё новые SNI
            self.sub("one", again + "\n" + N2 + "\n")
            self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [self.N1_ROLLED, N2], "список не меняется")
        self.assertEqual(self.reloads(), 2, "и podkop не перезапускается")
        self.assertIn("Без изменений", self.status()[1])
        # по кнопке (force) — ещё одна попытка
        self.assertEqual(self.run_svc("sync", "force").returncode, 0)
        self.assertEqual(self.links(), [again, N2])
        self.assertEqual(self.reloads(), 3)
        # а лежащую ноду ИЗ ВТОРОЙ подписки кнопка не трогает: чужие серверы не повод перезапускаться
        self.set_opt("podkop_sub", "config", "url", ["https://sub.test/one", "https://sub.test/two"])
        ext1 = N2.replace("n2.example.net", "x7.example.net").replace("PBK_TWO", "PBK_X7").split("#")[0] + "#Foreign"
        self.sub("one", again + "\n" + N2 + "\n")
        self.sub("two", ext1 + "\n")
        self.health(**{"main-1-out": 110, "main-2-out": 95})
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [again, N2, ext1])
        n = self.reloads()
        self.health(**{"main-1-out": 110, "main-2-out": 95, "main-3-out": None})
        ext2 = ext1.replace("sid=bb22", "sid=7777")
        self.sub("two", ext2 + "\n")
        self.assertEqual(self.sync(), 0)                       # первая попытка — как у всех
        self.assertEqual(self.reloads(), n + 1)
        self.sub("two", ext1.replace("sid=bb22", "sid=8888") + "\n")
        self.assertEqual(self.run_svc("sync", "force").returncode, 0)
        self.assertEqual(self.links(), [again, N2, ext2], "по кнопке чужая лежащая нода не меняется")
        self.assertEqual(self.reloads(), n + 1)
        self.set_opt("podkop_sub", "config", "url", ["https://sub.test/one"])
        self.sub("one", self.N1_ROLLED + "\n" + N2 + "\n")
        self.sync()
        # нода ожила — отметка снимается, дальше обычное закрепление
        self.health(**{"main-1-out": 110, "main-2-out": 95})
        self.sub("one", self.N1_ROLLED + "\n" + N2 + "\n")
        self.sync()
        self.assertEqual(self.links(), [again, N2])
        self.assertNotIn("не отвечают", self.status()[1])

    def test_removed_subscription_does_not_leave_dead_counts(self):
        """Убрали вторую подписку с лежащими нодами — в статусе не должно остаться «не отвечают: N»."""
        self.set_opt("podkop_sub", "config", "url", ["https://sub.test/one", "https://sub.test/two"])
        foreign = N2.replace("n2.example.net", "x7.example.net").replace("PBK_TWO", "PBK_X7").split("#")[0] + "#Foreign"
        self.sub("two", foreign + "\n")
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95, "main-3-out": None})
        self.set_opt("podkop_sub", "config", "url", ["https://sub.test/one"])
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, N2])
        self.assertNotIn("не отвечают", self.status()[1])
        with open(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main.dead")) as f:
            self.assertEqual(f.read().strip(), "")

    def test_changed_public_key_is_never_stuck(self):
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95})
        new1 = self.N1_ROLLED.replace("PBK_ONE", "PBK_NEW")
        self.sub("one", new1 + "\n" + N2 + "\n")
        self.sync()
        self.assertEqual(self.links(), [new1, N2], "смена ключа — другая нода, закрепление не действует")
        self.assertEqual(self.reloads(), 2)

    def test_changed_address_or_port_is_never_stuck(self):
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95})
        moved = self.N1_ROLLED.replace("n1.example.net:443", "n9.example.net:8443")
        self.sub("one", moved + "\n" + N2 + "\n")
        self.sync()
        self.assertEqual(self.links(), [moved, N2])
        self.assertEqual(self.reloads(), 2)

    def test_no_health_data_means_no_sticking(self):
        """Clash API недоступен (выключен YACD): безопаснее взять свежие значения."""
        self.sync()
        self.sub("one", self.N1_ROLLED + "\n" + N2 + "\n")
        self.sync()
        self.assertEqual(self.links(), [self.N1_ROLLED, N2])
        self.assertEqual(self.reloads(), 2)
        self.assertNotIn("сохранены", self.status()[1])

    def test_node_without_history_is_treated_as_broken(self):
        self.sync()
        self.health(**{"main-2-out": 95})          # про main-1-out данных нет вовсе
        self.sub("one", self.N1_ROLLED + "\n" + self.N2_ROLLED + "\n")
        self.sync()
        self.assertEqual(self.links(), [self.N1_ROLLED, N2])

    def test_option_off_disables_sticking(self):
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95})
        self.set_opt("podkop_sub", "config", "sticky", "0")
        self.sub("one", self.N1_ROLLED + "\n" + N2 + "\n")
        self.sync()
        self.assertEqual(self.links(), [self.N1_ROLLED, N2])
        self.assertEqual(self.reloads(), 2)

    def test_rename_with_sticking_updates_name_only(self):
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95})
        self.sub("one", self.N1_ROLLED.split("#")[0] + "#Renamed\n" + N2 + "\n")
        self.sync()
        self.assertEqual(self.links(), [N1.split("#")[0] + "#Renamed", N2])
        self.assertEqual(self.reloads(), 1)

    def test_manual_and_external_nodes_are_not_touched_by_sticking(self):
        ext = "vless://ext@ext.example.net:443?type=tcp&sni=e.example#external"
        man = "vless://m@manual.example.net:443?type=tcp&sni=old.example#manual"
        d = self.read_db()
        d["podkop"]["main"]["urltest_proxy_links"] = [ext]
        d["podkop_sub"]["config"]["manual_nodes"] = man
        self.write_db(d)
        self.sync()
        self.assertEqual(self.links(), [ext, man, N1, N2])
        # порядок в секции: 1 — внешняя, 2 — ручная, 3 и 4 — из подписки
        self.health(**{"main-1-out": 50, "main-2-out": 60, "main-3-out": 120, "main-4-out": 95})
        man2 = man.replace("sni=old.example", "sni=new.example")     # пользователь сам поменял SNI ручной ноды
        self.set_opt("podkop_sub", "config", "manual_nodes", man2)
        self.sub("one", self.N1_ROLLED + "\n" + self.N2_ROLLED + "\n")
        self.sync()
        self.assertEqual(self.links(), [ext, man2, N1, N2], "ручная правка применена, ноды подписки закреплены")
        self.assertEqual(self.reloads(), 2)

    def test_health_is_requested_from_clash_api(self):
        self.sync()
        self.assertTrue(any("http://127.0.0.1:9090/proxies" in l for l in self.log("curl.log")))


class ChosenSniTests(SyncEnv):
    """Владелец оставил на сервере одно имя SNI: оно должно примениться, даже если прежнее ещё работает."""
    NEW = N1.replace("sni=www.example.com", "sni=api.example.ru")

    def test_consistent_new_sni_is_applied_to_a_working_node(self):
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95})
        self.sub("one", self.NEW + "\n" + N2 + "\n")            # все скачивания дают одно и то же имя
        self.assertEqual(self.sync(), 0)
        self.assertIn("sni=api.example.ru", self.links()[0])
        self.assertEqual(self.links()[1], N2, "вторая нода не менялась — её не трогаем")
        self.assertEqual(self.reloads(), 2)
        self.assertIn("приняты новые параметры с сервера: 1", self.status()[1])
        self.assertEqual(self.sync(), 0)                           # дальше тихо
        self.assertEqual(self.reloads(), 2)
        self.assertIn("Без изменений", self.status()[1])
        self.assertEqual(len([l for l in self.log("curl.log") if "sample_" in l]) % 3, 0, "по три доп. скачивания на синк")

    def test_random_sni_is_still_ignored(self):
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95})
        self.sub("one", self.NEW + "\n" + N2 + "\n", noisy=True)  # панель выдаёт случайные имена
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, N2])
        self.assertEqual(self.reloads(), 1)

    def test_consistent_sni_revives_a_frozen_dead_node(self):
        self.sync()
        self.health(**{"main-1-out": None, "main-2-out": 95})
        rolled = N1.replace("sni=www.example.com", "sni=bad.example.com")
        self.sub("one", rolled + "\n" + N2 + "\n", noisy=True)
        self.sync()                                                # нода не отвечает: свежие значения, один раз
        dead_link = self.links()[0]
        self.sub("one", rolled.replace("bad.example.com", "bad2.example.com") + "\n" + N2 + "\n", noisy=True)
        self.sync()
        self.assertEqual(self.links()[0], dead_link, "лежащую ноду со случайными именами больше не трогаем")
        self.sub("one", self.NEW + "\n" + N2 + "\n")            # владелец оставил одно имя
        n = self.reloads()
        self.assertEqual(self.sync(), 0)
        self.assertIn("sni=api.example.ru", self.links()[0])
        self.assertEqual(self.reloads(), n + 1)

    def test_only_first_subscription_is_sampled(self):
        self.set_opt("podkop_sub", "config", "url", ["https://sub.test/one", "https://sub.test/two"])
        foreign = N2.replace("n2.example.net", "x7.example.net").replace("PBK_TWO", "PBK_X7").split("#")[0] + "#Foreign"
        self.sub("two", foreign + "\n")
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95, "main-3-out": 80})
        self.sub("two", foreign.replace("sni=www.example.org", "sni=other.example.org") + "\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links()[2], foreign, "чужая подписка: одно скачивание, имя остаётся закреплённым")
        self.assertFalse(any("sample_" in l and "two" in l for l in self.log("curl.log")))


class UrlBindingTests(SyncEnv):
    def setUp(self):
        super().setUp()
        self._script(os.path.join(self.root, "usr/libexec/podkop_sub_dryrun"), r"""#!/bin/sh
[ -f "$STUB/preflight_on" ] || exit 3
if [ ! -f "$STUB/allow_bad" ] && grep -q BADNODE "$2"; then exit 1; fi
exec python3 - "$3" "$5" <<'PYTHON'
import json, os, sys
from urllib.parse import urlsplit, unquote
out = []
for row in open(sys.argv[2]):
    sec, link = row.strip().split("\t")
    u = urlsplit(link)
    out.append(dict(tag=sec + "-out", type=u.scheme, server=u.hostname, server_port=u.port,
                    uuid="wrong" if os.path.exists(os.environ["STUB"] + "/wrong") else unquote(u.username)))
json.dump(dict(outbounds=out), open(sys.argv[1], "w"))
PYTHON
""")
        self.flag("preflight_on")
        d = self.read_db()
        d["podkop"]["tv"] = {".type": "section", "connection_type": "proxy",
                             "proxy_config_type": "url", "proxy_string": N2}
        self.write_db(d)
        self.assertEqual(self.sync(), 0)
        self.bind()

    def info(self):
        return json.loads(self.run_svc("status").stdout)

    def bind(self):
        st = self.info()
        key = st["node_keys"][0].split(":", 1)[1]
        self.set_opt("podkop_sub", "config", "url_bindings", "tv:" + key + ":" + st["url_targets"]["tv"])

    def tv(self):
        return self.read_db()["podkop"]["tv"]["proxy_string"]

    def assign(self, action, dest, st=None, index=0):
        st = st or self.info()
        result = self.run_svc("assign", action, dest, st["node_keys"][index].split(":", 1)[1],
                              st["url_targets"].get(dest, ""), st["url_revision"])
        return result.stdout.strip()

    def test_create_without_fetch_and_detach(self):
        before = self.log("curl.log")
        self.flag("net_down")
        self.assertEqual(self.assign("create", "Video"), "created")
        self.assertEqual(self.read_db()["podkop"]["Video"], {
            ".type": "section", "connection_type": "proxy", "proxy_config_type": "url", "proxy_string": N1})
        st = self.info()
        self.assertIn("Video:", st["url_bindings"])
        self.assertEqual(self.assign("detach", "Video", st), "detached")
        self.assertEqual(self.read_db()["podkop"]["Video"]["proxy_string"], N1)
        self.assertNotIn("Video:", self.info()["url_bindings"])
        self.assertEqual(self.log("curl.log"), before)
        self.assertEqual((self.tv(), self.reloads()), (N2, 2))

    def test_deleted_section_detach_then_force(self):
        self.assertEqual(self.assign("create", "Video"), "created")
        d = self.read_db()
        del d["podkop"]["Video"]
        self.write_db(d)
        self.assertEqual(self.sync(), 0)
        self.assertIn("URL Video", self.status()[1])
        self.assertEqual(self.assign("detach", "Video"), "detached")
        self.assertEqual(self.run_svc("sync", "force").returncode, 0)
        st = self.info()
        self.assertNotIn("Video", st["message"] + st["url_bindings"])
        self.assertNotIn("Video", self.read_db()["podkop"])
        self.assertIn("tv:", st["url_bindings"])

    def test_excluded_binding_keeps_updating(self):
        self.set_opt("podkop_sub", "config", "exclude_names", "один")
        changed = N1.replace(":443", ":8443")
        self.sub("one", changed + "\n" + N2)
        self.assertEqual(self.sync(), 0)
        self.assertEqual((self.links(), self.tv()), ([N2], changed))
        self.assertEqual(self.status()[0], "ok")
        self.assertNotIn("PBK_ONE", str(self.info()))
        self.set_opt("podkop_sub", "config", "exclude_names", "")
        self.assertEqual(self.sync(), 0)
        self.assertCountEqual(self.links(), [N2, changed])

    def test_copy_and_adopt(self):
        self.assertEqual(self.assign("copy", "Video"), "copied")
        st = self.info()
        self.assertEqual(st["url_matches"]["Video"], "exact:" + st["node_keys"][0].split(":", 1)[1])
        self.assertNotIn("Video:", st["url_bindings"])
        self.assertEqual(self.assign("bind", "Video", st), "bound")
        self.assertEqual((self.reloads(), self.podkop_commits()), (2, 2))
        self.assertIn("Video:", self.info()["url_bindings"])

    def test_name_is_only_a_suggestion(self):
        self.assertEqual(self.assign("detach", "tv"), "detached")
        old = N1.replace(":443", ":8443").split("#")[0] + "#Один"
        self.set_opt("podkop", "tv", "proxy_string", old)
        st = self.info()
        self.assertTrue(st["url_matches"]["tv"].startswith("name:"))
        self.set_opt("podkop", "tv", "proxy_string", N2)
        self.assertEqual(self.assign("bind", "tv", st), "stale")
        self.assertEqual(self.tv(), N2)
        self.assertEqual(self.assign("bind", "tv"), "bound")
        self.assertEqual(self.tv(), N1)

    def test_create_guards(self):
        st = self.info()
        before = self.read_db()
        for name in ("main", "tv", "bad.name", "a;echo", "a"*33, ""):
            self.assertIn(self.assign("create", name, st), ("invalid", "exists"))
        self.flag("wrong")
        self.assertEqual(self.assign("create", "Video", st), "preflight")
        self.assertEqual(before, self.read_db())
        self.set_opt("podkop", "main", "urltest_proxy_links", [N2])
        self.assertEqual(self.assign("create", "Video", st), "missing")
        self.assertNotIn("Video", self.read_db()["podkop"])

    def test_create_rollback_and_stopped(self):
        self._script(os.path.join(self.stub, "bin", "podkop"), """#!/bin/sh
echo "$1" >> "$STUB/podkop.log"
if uci -q get podkop.Video >/dev/null; then exit 1; fi
exit 0
""")
        before = self.read_db()
        self.assertEqual(self.assign("create", "Video"), "rollback")
        self.assertEqual(self.read_db(), before)
        self.flag("podkop_disabled")
        self.assertEqual(self.assign("create", "Video"), "created")
        self.assertEqual(self.reloads(), 3)

    def test_url_only_then_together(self):
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.tv(), N1)
        self.assertEqual(self.sync(), 0)
        self.assertEqual((self.reloads(), self.podkop_commits()), (2, 2))
        changed = N1.replace(":443", ":8443").split("&sni=")[0] + "&sni=new.example.net&type=tcp#" + N1.split("#")[1]
        self.sub("one", changed)
        self.assertEqual(self.sync(), 0)
        self.assertEqual((self.tv(), self.links()), (changed, [changed]))
        self.assertEqual((self.reloads(), self.podkop_commits()), (3, 3))
        self.assertNotIn("PBK_ONE", str(self.info()))

    def test_manual_edit_and_detach(self):
        self.set_opt("podkop", "tv", "proxy_string", "manual")
        self.assertEqual(self.sync(), 0)
        self.assertEqual((self.tv(), self.status()[0]), ("manual", "warn"))
        self.bind()
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.tv(), N1)
        self.set_opt("podkop_sub", "config", "url_bindings", "")
        self.sub("one", N1.replace(":443", ":9443"))
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.tv(), N1)

    def test_missing_and_ambiguous(self):
        self.sub("one", N2)
        self.assertEqual(self.sync(), 0)
        self.assertEqual((self.tv(), self.status()[0]), (N2, "warn"))
        self.sub("one", N1 + "\n" + N1.replace(":443", ":9443"))
        self.assertEqual(self.sync(), 0)
        self.assertEqual((self.tv(), self.status()[0]), (N2, "warn"))
        self.assertEqual(self.info()["node_keys"], ["", ""])

    def test_same_name_reordered_subscriptions(self):
        self.sub("two", N1.replace(":443", ":9443"))
        self.set_opt("podkop_sub", "config", "url", ["https://example.net/two", self.read_db()["podkop_sub"]["config"]["url"][0]])
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.tv(), N1)
        self.assertEqual(len(set(self.info()["node_keys"])), 3)

    def test_multiple_targets_stopped(self):
        d = self.read_db()
        d["podkop"]["work"] = dict(d["podkop"]["tv"])
        c = d["podkop_sub"]["config"]
        c["url_bindings"] += " " + c["url_bindings"].replace("tv:", "work:")
        self.write_db(d)
        self.flag("no_singbox")
        self.set_opt("dhcp", "@dnsmasq[0]", "server", ["192.0.2.53"])
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.read_db()["podkop"]["work"]["proxy_string"], N1)
        self.assertEqual((self.tv(), self.reloads(), self.podkop_commits()), (N1, 1, 2))

    def test_wrong_mode(self):
        self.set_opt("podkop", "tv", "proxy_config_type", "urltest")
        self.assertEqual(self.sync(), 0)
        self.assertEqual((self.tv(), self.status()[0]), (N2, "warn"))
        self.assertEqual(self.info()["url_targets"], {})

    def test_fail_closed_and_rollback(self):
        self.flag("preflight_on", False)
        self.assertEqual(self.sync(), 1)
        self.assertEqual((self.tv(), self.reloads()), (N2, 1))
        self.flag("preflight_on")
        self.sub("one", N1 + "\n" + BAD_NODE)
        self.assertEqual(self.sync(), 1)
        self.assertEqual((self.tv(), self.reloads()), (N2, 1))
        self.flag("allow_bad")
        self.flag("wrong")
        self.assertEqual(self.sync(), 1)
        self.assertEqual((self.tv(), self.reloads()), (N2, 1))
        self.flag("wrong", False)
        self.assertEqual(self.sync(), 1)
        self.assertEqual((self.tv(), self.links(), self.reloads()), (N2, [N1, N2], 3))
        self.sub("one", N1)
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.tv(), N1)


class VersionTests(SyncEnv):
    def test_version_matches_makefile_and_is_reported(self):
        with open(os.path.join(HERE, "..", "luci-app-podkop-sync", "Makefile"), encoding="utf-8") as f:
            mk = [l.split(":=")[1].strip() for l in f if l.startswith("PKG_VERSION:=")][0]
        st = json.loads(self.run_svc("status").stdout)
        self.assertEqual(st["version"], mk + "-dev", "VERSION в podkop_sub_service должна совпадать с PKG_VERSION")

    def test_ci_build_number_is_shown(self):
        """Сборка на GitHub подставляет номер запуска той же командой sed, что в build.yml."""
        with open(SERVICE, encoding="utf-8") as f:
            src = f.read()
        self.assertEqual(src.count('\nRELEASE="dev"\n'), 1)
        stamped = os.path.join(self.root, "svc_stamped")
        self._script(stamped, src.replace('\nRELEASE="dev"\n', '\nRELEASE="57"\n'))
        out = subprocess.run(["sh", stamped, "status"], env=self.env, capture_output=True, text=True).stdout
        self.assertTrue(json.loads(out)["version"].endswith("-r57"), out)


class ProtectionTests(SyncEnv):
    """Нода, которую podkop не понимает, не должна оставлять дом без интернета."""
    # параметры в алфавитном порядке — так их выдаёт парсер
    XH = ("vless://11111111-2222-4333-8444-555555555555@x1.example.net:8443?encryption=none&fp=firefox"
          "&mode=stream-one&path=%2Fapi&pbk=PBK_X&security=reality&sid=dd44&sni=x.example.com&type=xhttp#XH")
    WS = ("vless://11111111-2222-4333-8444-555555555555@w1.example.net:443?encryption=none&fp=edge"
          "&host=w1.example.net&path=%2Ffeed&security=tls&sni=w1.example.net&type=ws#WS")
    KCP = "vless://11111111-2222-4333-8444-555555555555@k1.example.net:443?type=kcp&security=none#KCP"
    BAD = "vless://11111111-2222-4333-8444-555555555555@bad.example.net:443?type=tcp&security=none&x=BADNODE#Bad"
    BAD_R = ("vless://11111111-2222-4333-8444-555555555555@bad2.example.net:443?encryption=none&fp=firefox"
             "&pbk=PBK_B&security=reality&sid=77&sni=b.example.com&type=tcp&x=BADNODE#Bad")

    def sing_box_alive(self):
        return not os.path.exists(os.path.join(self.stub, "singbox_dead"))

    def test_xhttp_nodes_are_dropped_when_not_supported(self):
        """Сценарий с подпиской Liberty: xhttp-ноды отсекаются до записи, podkop не падает."""
        self.sub("one", N1 + "\n" + self.XH + "\n" + self.WS + "\n" + self.KCP + "\n" + N2 + "\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, self.WS, N2])
        self.assertTrue(self.sing_box_alive())
        st, msg = self.status()
        self.assertEqual(st, "ok")
        self.assertIn("#1=3", msg)
        self.assertIn("не поддерживаются podkop и пропущены: 2 (kcp: 1, xhttp: 1)", msg)

    def test_xhttp_nodes_are_kept_when_sing_box_supports_them(self):
        with open(os.path.join(self.stub, "features"), "w") as f:
            f.write('["tools.decode-link","with_quic"]')
        self.flag("xhttp_ok")
        self.sub("one", N1 + "\n" + self.XH + "\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, self.XH])
        self.assertNotIn("пропущены", self.status()[1])

    def test_manual_xhttp_node_is_skipped(self):
        ok_manual = "vless://m@manual.example.net:443?security=none#no-type-means-tcp"
        self.set_opt("podkop_sub", "config", "manual_nodes",
                     self.XH + "\n" + self.KCP + "\n" + self.XH.replace("type=xhttp", "type=XHTTP").replace("x1.", "x2.")
                     + "\n" + ok_manual + "\nvless://m@h.example.net:443?type=tcp#name-with-type=xhttp-inside")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [ok_manual, "vless://m@h.example.net:443?type=tcp#name-with-type=xhttp-inside", N1, N2])
        self.assertIn("пропущено ручных с неподдерживаемым транспортом: 3", self.status()[1])

    def test_rollback_when_podkop_rejects_new_nodes(self):
        self.sync()
        self.assertEqual(self.reloads(), 1)
        self.sub("one", N1 + "\n" + N2 + "\n" + self.BAD + "\n")     # транспорт допустимый, но podkop её не переварит
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N1, N2], "возвращён прежний список")
        self.assertTrue(self.sing_box_alive(), "после отката podkop снова работает")
        self.assertEqual(self.reloads(), 3, "попытка + откат")
        st, msg = self.status()
        self.assertEqual(st, "error")
        self.assertIn("возвращён прежний список (2)", msg)
        self.assertIn("Причина: The xhttp transport is not supported", msg)     # первая fatal-строка ЭТОЙ попытки
        self.assertNotIn("is invalid", msg)
        self.assertNotIn("OLD unrelated", msg)
        c = self.read_db()["podkop_sub"]["config"]
        self.assertEqual((c["last_sub"], c["last_count"]), ("2", "2"), "плитки показывают то, что реально применено")
        with open(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main")) as f:
            self.assertEqual(f.read().split(), [N1, N2], "реестр тоже возвращён")

    def test_rejected_set_is_not_applied_again(self):
        """Ночной cron не должен ронять сеть каждый раз одной и той же плохой подпиской."""
        self.sync()
        self.sub("one", N1 + "\n" + N2 + "\n" + self.BAD + "\n")
        self.sync()
        n = self.reloads()
        # панель при следующем скачивании выдала другие SNI/short id — набор по сути тот же
        rolled = (N1.replace("sni=www.example.com", "sni=zzz.example.com").replace("sid=aa11", "sid=9999") + "\n" + N2 + "\n"
                  + self.BAD_R.replace("sni=b.example.com", "sni=other.example.com").replace("sid=77", "sid=88").replace("#Bad", "#Renamed") + "\n")
        self.sub("one", N1 + "\n" + N2 + "\n" + self.BAD_R + "\n")
        self.assertEqual(self.sync(), 1)                 # другой плохой набор — честная попытка и откат
        n = self.reloads()
        self.sub("one", rolled)
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.reloads(), n, "podkop больше не дёргаем: набор тот же с точностью до SNI/short id/имён")
        self.assertEqual(self.links(), [N1, N2])
        self.assertIn("уже отверг", self.status()[1])
        # кнопка в LuCI (force) — человек просит попробовать ещё раз
        self.assertEqual(self.run_svc("sync", "force").returncode, 1)
        self.assertEqual(self.reloads(), n + 2, "по кнопке попытка делается")
        n = self.reloads()
        # podkop обновили — пробуем снова (и снова откатываемся, раз нода всё ещё плохая)
        with open(os.path.join(self.stub, "version"), "w") as f:
            f.write("v0.8.0")
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.reloads(), n + 2)
        # плохую ноду убрали из подписки — всё применяется, отметка об отказе снята
        self.sub("one", N1 + "\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1])
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main.rejected")))

    def test_rollback_keeps_external_and_manual_nodes(self):
        ext = "vless://ext@ext.example.net:443?type=tcp#external"
        d = self.read_db()
        d["podkop"]["main"]["urltest_proxy_links"] = [ext]
        self.write_db(d)
        self.sync()
        self.assertEqual(self.links(), [ext, N1, N2])
        self.set_opt("podkop_sub", "config", "manual_nodes", self.BAD)
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [ext, N1, N2])
        self.assertTrue(self.sing_box_alive())

    def test_no_previous_list_means_nothing_to_roll_back_to(self):
        self.sub("one", self.BAD + "\n")
        self.assertEqual(self.sync(), 1)
        st, msg = self.status()
        self.assertEqual(st, "error")
        self.assertIn("вернуть нечего", msg)

    def test_rollback_failure_is_reported_and_not_remembered(self):
        """Podkop не поднялся и на прежнем списке: виноваты не ноды, отказ запоминать нельзя."""
        self.sync()
        n3 = N2.replace("n2.example.net", "n3.example.net").split("#")[0] + "#Three"
        self.sub("one", N1 + "\n" + N2 + "\n" + n3 + "\n")          # набор хороший
        self.flag("podkop_fail")                                      # но podkop сейчас не запускается вообще
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N1, N2], "прежний список всё равно записан")
        self.assertIn("ни на новых нодах, ни на прежних", self.status()[1])
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main.rejected")))
        self.flag("podkop_fail", False)                               # причину устранили
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, N2, n3], "хороший набор применяется при следующем запуске")

    def test_write_failure_during_rollback_is_reported_honestly(self):
        self.sync()
        self.sub("one", N1 + "\n" + self.BAD + "\n")
        # запись нового списка проходит, а при откате uci начинает отказывать
        self._script(os.path.join(self.stub, "bin", "podkop"),
                     '#!/bin/sh\ncase "$1" in get_sing_box_features) echo "[]"; exit 0;; show_version) echo v; exit 0;; esac\n'
                     'echo "$*" >> "$STUB/podkop.log"\ntouch "$FAKE_UCI_DB.fail_add"\ntouch "$STUB/singbox_dead"\nexit 1\n')
        self.assertEqual(self.sync(), 1)
        msg = self.status()[1]
        self.assertIn("вернуть прежний список не удалось", msg)
        self.assertNotIn("был пуст", msg)
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main.rejected")))

    def test_termination_signal_during_reload_does_not_skip_rollback(self):
        self.sync()
        self.sub("one", N1 + "\n" + N2 + "\n" + self.BAD + "\n")
        self.flag("term_parent")                 # во время podkop reload процессу sync прилетает SIGTERM
        self.sync()
        self.assertEqual(self.links(), [N1, N2], "откат выполнен, несмотря на сигнал")
        self.assertTrue(self.sing_box_alive())
        self.assertEqual(self.status()[0], "error")
        self.assertFalse(os.path.exists(os.path.join(self.root, "tmp", "podkop_sub.lock")))

    def test_subscription_with_only_unsupported_nodes_does_not_block_others(self):
        """Ровно сценарий инцидента: добавили вторую подписку, а в ней один xhttp."""
        self.set_opt("podkop_sub", "config", "url", ["https://sub.test/one", "https://sub.test/two"])
        self.sub("two", self.XH + "\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, N2])
        st, msg = self.status()
        self.assertEqual(st, "ok")
        self.assertIn("#2=0(транспорт не поддерживается)", msg)
        self.sub("one", N1 + "\n")              # первая подписка продолжает обновляться
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1])

    def test_flapping_sing_box_is_not_taken_for_success(self):
        """sing-box стартует и сразу падает, procd его перезапускает: pid каждый раз новый."""
        self.sync()
        self.sub("one", N1 + "\n")
        self.flag("singbox_flapping")
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.status()[0], "error")

    def test_dead_podkop_is_revived_when_nothing_changed(self):
        self.sync()
        self.flag("no_singbox")
        self.assertEqual(self.sync(), 1)
        self.assertIn("podkop не запускается", self.status()[1])
        self.flag("no_singbox", False)
        self.flag("singbox_dead")                # sing-box лежит, список не менялся; reload его поднимет
        n = self.reloads()
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.reloads(), n + 1)
        self.assertIn("Podkop не работал — перезапущен", self.status()[1])

    def test_sync_finishing_during_status_requires_fresh_read(self):
        lock = os.path.join(self.root, "tmp", "podkop_sub.lock")
        os.mkdir(lock)
        with open(os.path.join(lock, "pid"), "w") as f:
            f.write(str(os.getpid()))
        # Завершение после чтения отчёта, но до перечисления нод Podkop.
        with open(os.path.join(self.root, "lib", "functions.sh"), "a") as f:
            f.write('config_load() { __PKG="$1"; if [ "$1" = podkop ]; then release_lock; fi; }\n')
        self.assertTrue(json.loads(self.run_svc("status").stdout)["running"])
        self.assertFalse(json.loads(self.run_svc("status").stdout)["running"])

    def test_status_reports_running_sync(self):
        self.assertFalse(json.loads(self.run_svc("status").stdout)["running"])
        lock = os.path.join(self.root, "tmp", "podkop_sub.lock")
        os.mkdir(lock)
        with open(os.path.join(lock, "pid"), "w") as f:
            f.write(str(os.getpid()))
        self.assertTrue(json.loads(self.run_svc("status").stdout)["running"])


class PodkopStateTests(SyncEnv):
    """Podkop не установлен / остановлен штатно / поднят наполовину (DNS мимо sing-box)."""

    def dns_to_provider(self):
        self.set_opt("dhcp", "@dnsmasq[0]", "server", ["77.37.251.33"])

    def test_missing_podkop_is_reported_and_nothing_is_written(self):
        os.remove(os.path.join(self.stub, "bin", "podkop"))
        os.remove(os.path.join(self.root, "etc", "init.d", "podkop"))
        self.assertEqual(self.sync(), 1)
        st, msg = self.status()
        self.assertEqual(st, "error")
        self.assertIn("Podkop не установлен", msg)
        self.assertEqual(self.links(), [])
        self.assertEqual(self.log("curl.log"), [], "без podkop подписку даже не скачиваем")
        self.assertIs(json.loads(self.run_svc("status").stdout)["podkop"], False)

    def test_status_reports_podkop_present(self):
        self.assertIs(json.loads(self.run_svc("status").stdout)["podkop"], True)

    def test_stopped_podkop_gets_the_list_but_is_not_started(self):
        """`service podkop stop`: sing-box не работает, DNS возвращён провайдеру. `podkop reload`
        поднял бы nft и sing-box, а DNS остался бы мимо — ноды живые, трафик в VPN не идёт."""
        self.flag("no_singbox")
        self.dns_to_provider()
        self.assertEqual(self.sync(), 0)
        st, msg = self.status()
        self.assertEqual(st, "ok", msg)
        self.assertIn("Podkop остановлен — список записан", msg)
        self.assertEqual(len(self.links()), 2)
        self.assertEqual(self.reloads(), 0)
        self.assertEqual(self.log("initd.log"), [])

    def test_stopped_podkop_is_not_started_when_nothing_changed(self):
        self.sync()
        n = self.reloads()
        self.flag("no_singbox")
        self.dns_to_provider()
        self.assertEqual(self.sync(), 0)
        self.assertIn("Podkop остановлен — не запускался", self.status()[1])
        self.assertEqual(self.reloads(), n)

    def test_crashed_singbox_is_still_revived(self):
        """sing-box упал, а DNS по-прежнему смотрит на 127.0.0.42 — это не штатная остановка."""
        self.sync()
        self.flag("singbox_dead")
        n = self.reloads()
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.reloads(), n + 1)
        self.assertIn("Podkop не работал — перезапущен", self.status()[1])

    def test_half_started_podkop_gets_a_full_restart(self):
        """sing-box работает, но DNS мимо него (podkop когда-то подняли через reload после stop):
        после reload плагин обязан довести дело до конца полным перезапуском службы."""
        self.dns_to_provider()
        self.assertEqual(self.sync(), 0)
        st, msg = self.status()
        self.assertEqual(st, "ok", msg)
        self.assertEqual(self.reloads(), 1)
        self.assertEqual(self.log("initd.log"), ["restart"])
        self.assertIn("перезапущен полностью", msg)
        self.assertEqual(self.read_db()["dhcp"]["@dnsmasq[0]"]["server"], "127.0.0.42")

    def test_half_started_podkop_is_fixed_even_when_nothing_changed(self):
        """Самый частый прогон — «без изменений»: и в нём DNS мимо sing-box надо чинить."""
        self.sync()
        self.dns_to_provider()
        n = self.reloads()
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.reloads(), n)
        self.assertEqual(self.log("initd.log"), ["restart"])
        self.assertIn("выполнен полный перезапуск", self.status()[1])

    def test_restart_that_does_not_fix_dns_is_an_error(self):
        self.flag("restart_no_dns")
        self.dns_to_provider()
        self.assertEqual(self.sync(), 1)       # ноды применены, но это ошибка
        st, msg = self.status()
        self.assertEqual(st, "error", msg)
        self.assertIn("DNS роутера не направлен на Podkop", msg)
        self.assertEqual(len(self.links()), 2, "ноды тут ни при чём — список не откатывается")
        self.assertEqual(self.sync(), 1)       # и повторный прогон «без изменений» не притворяется успехом
        self.assertEqual(self.status()[0], "error")

    def _settings(self, **kv):
        d = self.read_db()
        d["podkop"].setdefault("settings", {".type": "settings"}).update(kv)
        self.write_db(d)

    def test_shutdown_flag_marks_a_stopped_podkop_even_without_dns_control(self):
        """dont_touch_dhcp=1: по DNS ничего не понять, но podkop сам пишет shutdown_correctly=1."""
        self._settings(dont_touch_dhcp="1", shutdown_correctly="1")
        self.flag("no_singbox")
        self.assertEqual(self.sync(), 0)
        self.assertIn("Podkop остановлен — список записан", self.status()[1])
        self.assertEqual(self.reloads(), 0)

    def test_shutdown_flag_zero_means_crashed_not_stopped(self):
        self.sync()
        self._settings(shutdown_correctly="0")
        self.dns_to_provider()                 # даже если DNS выглядит «возвращённым»
        self.flag("singbox_dead")
        n = self.reloads()
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.reloads(), n + 1)

    def test_dont_touch_dhcp_means_dns_is_not_our_business(self):
        d = self.read_db()
        d["podkop"]["settings"] = {".type": "settings", "dont_touch_dhcp": "1"}
        self.write_db(d)
        self.dns_to_provider()
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.log("initd.log"), [])
        self.assertIn("Podkop перезапущен.", self.status()[1])


class RouteStateTests(SyncEnv):
    """Плитка «Статус»: куда сейчас идёт трафик сети."""

    def route(self):
        return json.loads(self.run_svc("status").stdout)["route"]

    def test_fakeip_answer_means_traffic_goes_through_podkop(self):
        self.assertEqual(self.route(), "podkop")
        self.assertIn("fakeip.podkop.fyi 127.0.0.1", self.log("nslookup.log")[0])

    def test_real_answer_means_traffic_bypasses_podkop(self):
        """sing-box работает, но DNS отдаёт настоящие адреса — та самая «полуподнятая» поломка."""
        self.flag("dns_real")
        self.assertEqual(self.route(), "direct")

    def test_no_dns_answer_is_not_reported_as_working(self):
        self.flag("dns_dead")
        self.assertEqual(self.route(), "dns_error")

    def test_crashed_singbox(self):
        self.flag("no_singbox")
        self.assertEqual(self.route(), "down")

    def test_stopped_podkop(self):
        self.flag("no_singbox")
        self.set_opt("dhcp", "@dnsmasq[0]", "server", ["77.37.251.33"])
        self.assertEqual(self.route(), "stopped")

    def test_missing_podkop(self):
        os.remove(os.path.join(self.stub, "bin", "podkop"))
        self.assertEqual(self.route(), "none")

    def live(self):
        return json.loads(self.run_svc("route").stdout)

    def test_lightweight_route_does_not_read_nodes(self):
        self.assertEqual(self.live(), dict(route="podkop", running=False, recovery="", seconds=0))
        self.assertEqual(self.log("curl.log"), [])
        self.assertEqual(self.podkop_commits(), 0)
        self.flag("dns_real")
        self.assertEqual(self.live()["route"], "direct")
        self.flag("dns_dead")
        self.assertEqual(self.live()["route"], "dns_error")

    def test_dns_header_is_not_a_direct_answer(self):
        self._script(os.path.join(self.stub, "bin", "nslookup"),
                     '#!/bin/sh\necho "Server: 127.0.0.1"\necho "Address: 127.0.0.1:53"\necho "SERVFAIL"\n')
        self.assertEqual(self.live()["route"], "dns_error")

    def test_restart_timing_is_not_sync_duration(self):
        import time
        lock = Path(self.root, "tmp/podkop_sub.lock")
        lock.mkdir()
        (lock / "pid").write_text(str(os.getpid()))
        self.assertEqual(self.live()["route"], "podkop")
        up = Path("/proc/uptime")
        now = int(float(up.read_text().split()[0])) if up.exists() else int(time.time())
        (lock / "restart").write_text(str(now - 9) + "\n")
        self.flag("no_singbox")
        st = self.live()
        self.assertEqual((st["route"], st["recovery"]), ("restarting", "measuring"))
        self.assertTrue(st["running"])
        self.assertGreaterEqual(st["seconds"], 9)

    def test_success_and_unchanged_sync(self):
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.live()["recovery"], "confirmed")
        self.assertEqual(json.loads(self.run_svc("status").stdout)["recovery"], "confirmed")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.live()["recovery"], "")
        self.assertEqual(self.reloads(), 1)

    def test_old_recovery_note_expires(self):
        # На свежем CI-раннере uptime может быть меньше пяти минут.
        svc = Path(self.root) / "timed_service"
        svc.write_text(Path(SERVICE).read_text().replace("route_clock() {", "route_clock() { echo 500; return;"))
        (Path(self.root) / "tmp/podkop_sub.recovery").write_text("confirmed 12 199\n")
        st = json.loads(subprocess.check_output(["sh", svc, "route"], env=self.env))
        self.assertEqual((st["recovery"], st["seconds"]), ("", 0))

    def test_stopped_sync_does_not_time_a_restart(self):
        self.flag("no_singbox")
        self.set_opt("dhcp", "@dnsmasq[0]", "server", ["192.0.2.53"])
        self.assertEqual(self.sync(), 0)
        st = self.live()
        self.assertEqual((st["route"], st["recovery"], self.reloads()), ("stopped", "", 0))

    def test_dns_timeout_never_reloads_or_rolls_back(self):
        self.flag("dns_dead")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(len(self.log("nslookup.log")), 6)
        self.assertEqual(self.live()["recovery"], "unconfirmed")
        self.assertEqual(self.live()["route"], "dns_error")
        self.assertEqual((self.reloads(), self.log("initd.log"), self.links()), (1, [], [N1, N2]))

    def test_waits_until_fakeip(self):
        self._script(os.path.join(self.stub, "bin", "nslookup"), """#!/bin/sh
echo probe >> "$STUB/nslookup.log"
echo "Name: fakeip.podkop.fyi"
case $(wc -l < "$STUB/nslookup.log" | tr -d ' ') in
  1) exit 1 ;;
  2) echo "Address: 192.0.2.31" ;;
  *) echo "Address 1: 198.19.0.5" ;;
esac
""")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(len(self.log("nslookup.log")), 3)
        self.assertEqual(self.live()["recovery"], "confirmed")
        self.assertEqual(self.reloads(), 1)

    def test_not_checked_while_sync_is_running(self):
        os.makedirs(os.path.join(self.root, "tmp", "podkop_sub.lock"))
        with open(os.path.join(self.root, "tmp", "podkop_sub.lock", "pid"), "w") as f:
            f.write(str(os.getpid()))
        st = json.loads(self.run_svc("status").stdout)
        self.assertTrue(st["running"])
        self.assertEqual(st["route"], "")
        self.assertEqual(self.log("nslookup.log"), [])


class PackageManagerTests(SyncEnv):
    def test_upgrade_enables_hy2_only_once(self):
        body = Path(PKG, "etc/uci-defaults/luci-app-podkop-sync").read_text()
        script = body[body.index("migrate_hy2()"):body.index("migrate_hy2 || exit 1")] + "migrate_hy2"
        env = dict(self.env, PATH=self.env["PODKOP_SUB_PATH"])
        before = self.read_db()
        subprocess.run(["sh", "-c", script], env=env, check=True)
        before["podkop_sub"]["config"].update(hy2="1", hy2_default_applied="1")
        self.assertEqual(self.read_db(), before)
        self.set_opt("podkop_sub", "config", "hy2", "0")
        subprocess.run(["sh", "-c", script], env=env, check=True)
        self.assertEqual(self.read_db()["podkop_sub"]["config"]["hy2"], "0")

    def test_cleanup_covers_both_package_managers(self):
        with open(os.path.join(PKG, "etc", "uci-defaults", "luci-app-podkop-sync"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("/etc/config/podkop_sub-opkg", src)
        self.assertIn("/etc/config/podkop_sub.apk-new", src)

    def test_registry_survives_sysupgrade(self):
        with open(os.path.join(HERE, "..", "luci-app-podkop-sync", "Makefile"), encoding="utf-8") as f:
            mk = f.read()
        conf = mk.split("define Package/luci-app-podkop-sync/conffiles\n", 1)[1].split("\nendef", 1)[0]
        self.assertEqual(conf.split(), ["/etc/config/podkop_sub", "/etc/podkop_sub.managed.d/"])

    def test_release_number_is_numeric_for_apk(self):
        """apk принимает выпуск только вида -r<число>; CI подставляет номер запуска."""
        with open(os.path.join(HERE, "..", "luci-app-podkop-sync", "Makefile"), encoding="utf-8") as f:
            rel = [l.split(":=")[1].strip() for l in f if l.startswith("PKG_RELEASE:=")][0]
        self.assertTrue(rel.isdigit(), rel)
        with open(os.path.join(HERE, "..", ".github", "workflows", "build.yml"), encoding="utf-8") as f:
            wf = f.read()
        self.assertIn("ext: ipk", wf)
        self.assertIn("ext: apk", wf)

    def test_package_manager_is_detected(self):
        """apk — только вместе со своей базой /lib/apk/db; иначе opkg."""
        b = os.path.join(self.stub, "bin")
        for pm in ("apk", "opkg"):
            self._script(os.path.join(b, pm), '#!/bin/sh\necho "%s $*" >> "$STUB/pm.log"\nexit 0\n' % pm)
        with open(SERVICE, encoding="utf-8") as f:
            src = f.read()
        fn = src.split("pkg_manager() {", 1)[1].split("\n}\n", 1)[0]
        probe = os.path.join(self.root, "pm_probe")
        self._script(probe, "#!/bin/sh\npkg_manager() {" + fn + "\n}\npkg_manager\n")
        env = dict(self.env, PATH=b + os.pathsep + "/usr/bin:/bin", ROOT=self.root)
        self.assertEqual(subprocess.run(["sh", probe], env=env, capture_output=True, text=True).stdout.strip(), "opkg",
                         "apk без своей базы — не признак OpenWrt 25.12")
        os.makedirs(os.path.join(self.root, "lib", "apk", "db"))
        self.assertEqual(subprocess.run(["sh", probe], env=env, capture_output=True, text=True).stdout.strip(), "apk")
        os.remove(os.path.join(b, "apk"))
        self.assertEqual(subprocess.run(["sh", probe], env=env, capture_output=True, text=True).stdout.strip(), "opkg")


class OriginsTests(SyncEnv):
    """Плагин сообщает, из какой подписки каждая нода: по этому проба проверяет только «свои»."""

    def origins(self):
        p = os.path.join(self.root, "etc", "podkop_sub.managed.d", "main.origins")
        if not os.path.exists(p):
            return None
        with open(p, encoding="utf-8") as f:
            return [tuple(l.rstrip("\n").split("\t", 1)) for l in f if l.strip()]

    def test_origins_follow_subscription_order(self):
        ext = "vless://ext@ext.example.net:443?type=tcp#external"
        man = "vless://m@manual.example.net:443?type=tcp#manual"
        n3 = N2.replace("n2.example.net", "n3.example.net").split("#")[0] + "#Three"
        d = self.read_db()
        d["podkop"]["main"]["urltest_proxy_links"] = [ext]
        d["podkop_sub"]["config"]["manual_nodes"] = man
        d["podkop_sub"]["config"]["url"] = ["https://sub.test/one", "https://sub.test/two"]
        self.write_db(d)
        self.sub("two", n3 + "\n" + N1 + "\n")           # N1 есть в обеих: считается нодой первой подписки
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [ext, man, N1, N2, n3])
        self.assertEqual(self.origins(), [("0", man), ("1", N1), ("1", N2), ("2", n3)],
                         "внешней ноды в файле нет, ручная — 0, дальше по номерам подписок")

    def test_origins_are_kept_in_sync_without_changes_and_on_rollback(self):
        self.sync()
        self.assertEqual(self.origins(), [("1", N1), ("1", N2)])
        os.remove(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main.origins"))
        self.sync()                                        # список не менялся, файл восстановлен
        self.assertEqual(self.origins(), [("1", N1), ("1", N2)])
        self.sub("one", N1 + "\n" + N2 + "\n" + ProtectionTests.BAD + "\n")
        self.assertEqual(self.sync(), 1)                   # откат
        self.assertEqual(self.origins(), [("1", N1), ("1", N2)], "после отката источники тоже прежние")

    def test_origins_use_sticky_links(self):
        self.sync()
        self.health(**{"main-1-out": 120, "main-2-out": 95})
        self.sub("one", StickyTests.N1_ROLLED + "\n" + N2 + "\n", noisy=True)
        self.sync()
        self.assertEqual(self.origins(), [("1", N1), ("1", N2)], "в файле те же ссылки, что записаны в podkop")


class Hy2Tests(SyncEnv):
    HY = "hy2://private%40test@h.example.net:443?alpn=h3&sni=s.example.net#Hello"

    def setUp(self):
        super().setUp()
        self.set_opt("podkop_sub", "config", "hy2", "1")
        self.sub("one", N1 + "\n" + self.HY)
        self._script(os.path.join(self.root, "usr", "libexec", "podkop_sub_dryrun"), """#!/bin/sh
exec python3 - "$@" <<'PY'
import json, os, sys
from urllib.parse import urlsplit, unquote
section, links, path, mode = sys.argv[1:5]
def flag(name):
    return os.path.exists(os.path.join(os.environ['STUB'], name))
if flag('old'):
    sys.exit(3)
out = []
for i, line in enumerate(open(links), 1):
    u = urlsplit(line.strip())
    if u.scheme != 'hy2':
        continue
    password = unquote(u.username)
    if flag('reject') and password != 'test':
        open(path + '.log', 'w').write('[fatal] ' + password)
        sys.exit(1)
    out.append(dict(type='hysteria2', tag='%s-%d-out' % (section, i), server=u.hostname,
                    server_port=u.port, password=u.username if flag('broken') else password,
                    tls=dict(enabled=True, server_name='s.example.net', alpn=['h3'])))
json.dump(dict(outbounds=out), open(path, 'w'))
PY
""")

    def test_protocol_selection_and_report(self):
        self.set_opt("podkop_sub", "config", "url", ["https://sub.example.net/one", "https://sub.example.net/two"])
        self.set_opt("podkop_sub", "config", "vless", "0")
        self.set_opt("podkop_sub", "config", "manual_nodes", N2)
        self.sub("one", N1)
        self.sub("two", self.HY + "\nss://unsupported")
        self.assertEqual(self.sync(), 0, self.status())
        self.assertEqual(OriginsTests.origins(self), [('0', N2), ('2', self.HY)])
        raw = json.loads(self.run_svc("status").stdout)["stats"]
        stats = json.loads(raw)
        self.assertEqual(stats["profiles"], 3)
        self.assertEqual(stats["protocols"]["vless"]["disabled"], 1)
        self.assertEqual(stats["protocols"]["ss"]["unsupported"], 1)
        self.assertEqual(stats["protocols"]["hy2"]["selected"], 1)
        self.assertNotIn("private", raw)
        self.set_opt("podkop_sub", "config", "hy2", "0")
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N2, self.HY])
        self.assertFalse(json.loads(self.run_svc("status").stdout)["stats"])
        self.set_opt("podkop_sub", "config", "hy2", "1")
        self.sub("two", N1)
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N2, self.HY])
        self.assertEqual(self.reloads(), 1)

    def test_mixed_repeat_and_failure(self):
        self.assertEqual(self.sync(), 0, self.status())
        self.assertEqual(self.links(), [N1, self.HY])
        self.assertEqual(OriginsTests.origins(self), [('1', N1), ('1', self.HY)])
        self.sub("one", self.HY + "\n" + N1)
        commits = self.podkop_commits()
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.podkop_commits(), commits)
        os.remove(os.path.join(self.stub, "subs", "one"))
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N1, self.HY])
        status = self.run_svc("status").stdout
        self.assertNotIn("private", status)
        self.assertEqual(json.loads(status)["nodes"][1], "hy2://hidden@h.example.net:443#Hello")
        self.assertEqual(self.reloads(), 1)

    def test_hy2_default_with_and_without_import_support(self):
        d = self.read_db()
        del d["podkop_sub"]["config"]["hy2"]
        self.write_db(d)
        self.flag("old")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1])
        self.assertIn("пропущена", self.status()[1])
        self.flag("old", False)
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, self.HY])

    def test_default_and_old(self):
        self.set_opt("podkop_sub", "config", "hy2", "0")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1])
        self.set_opt("podkop_sub", "config", "hy2", "1")
        self.flag("old")
        with open(os.path.join(self.stub, "features"), "w") as f:
            f.write('["tools.decode-link","with_quic"]')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1])
        self.assertIn("пропущена", self.status()[1])
        self.sub("one", self.HY)
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N1])

    def test_bad_preflight_keeps_config(self):
        before = self.links()
        for flag in ("reject", "broken"):
            self.flag(flag)
            result = self.run_svc("sync")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(self.links(), before)
            self.assertNotIn("private", result.stderr + result.stdout + self.status()[1] + str(self.log("syslog")))
            self.flag(flag, False)
        self.assertEqual(self.reloads(), 0)

    def test_stopped_manual_and_multiple_sources(self):
        self.flag("no_singbox")
        self.set_opt("dhcp", "@dnsmasq[0]", "server", ["192.0.2.53"])
        self.set_opt("podkop_sub", "config", "manual_nodes", self.HY.replace("hy2:", "hysteria2:"))
        self.set_opt("podkop_sub", "config", "url", ["https://sub.example.net/one", "https://sub.example.net/two"])
        self.sub("two", N2)
        self.assertEqual(self.sync(), 0, self.status())
        self.assertEqual(OriginsTests.origins(self), [('0', self.HY), ('1', N1), ('2', N2)])
        self.assertEqual(self.reloads(), 0)
        self.assertEqual(self.log("initd.log"), [])


class PreflightTests(SyncEnv):
    """Проверка до применения: podkop не должен падать вовсе, если отказ можно предвидеть."""
    BAD = ProtectionTests.BAD

    def setUp(self):
        super().setUp()
        self.flag("preflight_on")

    def test_bad_set_is_refused_without_touching_podkop(self):
        self.sync()
        self.assertEqual(self.reloads(), 1)
        commits = self.podkop_commits()
        self.sub("one", N1 + "\n" + N2 + "\n" + self.BAD + "\n")
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.reloads(), 1, "podkop не перезапускался — простоя не было")
        self.assertEqual(self.podkop_commits(), commits, "конфиг podkop не переписывался")
        self.assertEqual(self.links(), [N1, N2])
        st, msg = self.status()
        self.assertEqual(st, "error")
        self.assertIn("не сможет запуститься", msg)
        self.assertIn("список НЕ изменён", msg)
        self.assertIn("Причина: Node bad.example.net is not acceptable", msg)
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main.rejected")),
                         "простоя не было — запоминать отказ незачем")
        with open(os.path.join(self.root, "etc", "podkop_sub.managed.d", "main")) as f:
            self.assertEqual(f.read().split(), [N1, N2], "реестр не тронут")

    def test_good_set_passes_preflight_and_is_applied(self):
        self.sync()
        n3 = N2.replace("n2.example.net", "n3.example.net").split("#")[0] + "#Three"
        self.sub("one", N1 + "\n" + N2 + "\n" + n3 + "\n")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.links(), [N1, N2, n3])
        self.assertEqual(self.reloads(), 2)

    def test_preflight_runs_only_when_a_reload_is_coming(self):
        self.sync()
        n = len(self.log("dryrun.log"))
        self.assertEqual(n, 1)
        self.sync()                                              # без изменений
        self.sub("one", N1.split("#")[0] + "#Renamed\n" + N2 + "\n")
        self.sync()                                              # только имя
        self.assertEqual(len(self.log("dryrun.log")), n, "лишний раз конфиг не собираем")

    def test_unavailable_preflight_falls_back_to_rollback(self):
        self.sync()
        self.flag("preflight_on", False)                         # у «новой версии podkop» другое устройство
        self.sub("one", N1 + "\n" + N2 + "\n" + self.BAD + "\n")
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.links(), [N1, N2])
        self.assertIn("возвращён прежний список", self.status()[1])


class PackageScriptTests(SyncEnv):
    def _prerm(self):
        with open(os.path.join(HERE, "..", "luci-app-podkop-sync", "Makefile"), encoding="utf-8") as f:
            mk = f.read()
        body = mk.split("define Package/luci-app-podkop-sync/prerm\n", 1)[1].split("\nendef", 1)[0]
        return body.replace("$$", "$")

    def test_prerm_does_nothing_on_upgrade(self):
        """Система подключает prerm через «.» из default_prerm: $1 там — путь к обёртке,
        а признак обновления — PKG_UPGRADE=1. При обновлении реестр и cron трогать нельзя."""
        body = self._prerm()
        self.assertIn("rm -rf /etc/podkop_sub.managed.d", body)
        guard = body.index("PKG_UPGRADE")
        self.assertLess(guard, body.index("rm -rf"), "проверка обновления должна стоять до любых действий")
        self.assertLess(guard, body.index("/etc/init.d/podkop_sub stop"))
        script = os.path.join(self.root, "prerm-pkg")
        self._script(script, body)
        b = os.path.join(self.stub, "bin")
        for tool in ("rm", "sed"):
            self._script(os.path.join(b, tool), '#!/bin/sh\necho "%s $*" >> "$STUB/prerm.log"\n' % tool)
        # как в /lib/functions.sh: default_prerm <путь к обёртке> upgrade <версия>
        wrapper = 'default_prerm() { ( . "%s" ); }\ndefault_prerm /usr/lib/opkg/info/x.prerm upgrade 1.1.0-r1\n' % script
        env = dict(self.env, PATH=b, PKG_UPGRADE="1")
        env.pop("IPKG_INSTROOT", None)
        p = subprocess.run(["/bin/sh", "-c", wrapper], env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.log("prerm.log"), [], "при обновлении prerm не должен ничего удалять")
        # и по одному только аргументу «upgrade» (на случай прямого вызова) тоже
        env2 = dict(self.env, PATH=b)
        env2.pop("PKG_UPGRADE", None)
        p = subprocess.run(["/bin/sh", script, "upgrade", "1.1.0-r1"], env=env2, capture_output=True, text=True)
        self.assertEqual(self.log("prerm.log"), [])

    def test_postinst_removes_opkg_leftover_config(self):
        with open(os.path.join(PKG, "etc", "uci-defaults", "luci-app-podkop-sync"), encoding="utf-8") as f:
            self.assertIn("rm -f /etc/config/podkop_sub-opkg", f.read())


class CronTests(SyncEnv):
    def setUp(self):
        super().setUp()
        self.tab = Path(self.root, "etc/crontabs/root")
        self.before = (b"13 9 * * * /example/first\n"
                       b"0 4 * * * /usr/libexec/podkop_sub_service sync >/dev/null 2>&1 # podkop_sub_sync\n"
                       b"7 3 * * * /example/audit # podkop_sub_sync")
        self.tab.write_bytes(self.before)
        self.svc = Path(self.root, "usr/libexec/podkop_sub_service")
        self.svc.symlink_to(os.path.abspath(SERVICE))
        self.init = Path(self.root, "etc/init.d/podkop_sub")
        self.init_src = Path(PKG, "etc/init.d/podkop_sub")
        # Исполняем настоящий start_service, перехватываем только API procd.
        self._script(self.init, """#!/bin/sh
procd_open_instance() { echo "$1" > "$STUB/instance"; }
procd_set_param() { echo "$*" >> "$STUB/params"; }
procd_close_instance() { :; }
. "$INIT_SRC"
start_service
""")
        self.env["INIT_SRC"] = str(self.init_src)
        self._script(Path(self.stub, "bin/ubus"), """#!/bin/sh
[ "$1 $2 $3" = 'call service list' ] || exit 1
[ ! -f "$STUB/bus_down" ] || exit 1
name=$(cat "$STUB/instance") || exit 1
printf '{"podkop_sub":{"instances":{"%s":{"running":true}}}}' "$name"
""")
        self.rpc = Path(PKG, "usr/libexec/rpcd/luci.podkop_sub")

    def call(self, method):
        p = subprocess.run(["sh", self.rpc, "call", method], env=self.env, check=True, capture_output=True)
        return json.loads(p.stdout)["ok"]

    def test_schedule_modes_default_disable_and_change(self):
        db = self.read_db()
        del db["podkop_sub"]["config"]["cron"]
        self.write_db(db)
        for setting, expected in ((None, "24"), ("6", "6"), ("12", "12"), ("0", "0")):
            if setting is not None:
                self.set_opt("podkop_sub", "config", "cron", setting)
            self.assertTrue(self.call("update_cron"))
            self.assertTrue(self.call("cron_status"))
            self.assertEqual(self.log("instance"), ["timer_" + expected])
            self.assertIn("command %s timer %s" % (self.svc, expected), self.log("params"))
        self.set_opt("podkop_sub", "config", "cron", "24")
        self.set_opt("podkop_sub", "config", "enabled", "0")
        self.assertTrue(self.call("update_cron"))
        self.assertEqual(self.log("instance"), ["timer_0"])
        self.assertEqual(self.tab.read_bytes(), self.before)
        self.assertFalse(self.log("cron.log"))

    def test_foreign_edit_during_apply_survives_byte_for_byte(self):
        inode = self.tab.stat().st_ino
        p = self.init.read_text().replace("start_service\n", 'printf "\\n7 3 * * * /example/late" >> "$PODKOP_SUB_ROOT/etc/crontabs/root"\nstart_service\n')
        self._script(self.init, p)
        self.assertTrue(self.call("update_cron"))
        self.assertEqual(self.tab.stat().st_ino, inode)
        self.assertEqual(self.tab.read_bytes(), self.before + b"\n7 3 * * * /example/late")

    def test_failed_apply_and_unavailable_status_with_full_tmp(self):
        self.assertTrue(self.call("update_cron"))
        self.set_opt("podkop_sub", "config", "cron", "6")
        self._script(self.init, "#!/bin/sh\nexit 1\n")
        tmp = Path(self.root, "tmp")
        shutil.rmtree(tmp)
        tmp.write_text("no state files can be created")
        self.assertFalse(self.call("update_cron"))
        self.assertFalse(self.call("cron_status"))  # прежний режим не подтверждает новый
        self.flag("bus_down")
        self.assertIsNone(self.call("cron_status"))
        self.assertEqual(self.tab.read_bytes(), self.before)

    def test_absent_invalid_and_unreadable_config_fail_closed(self):
        for config in ({}, {".type": "wrong"}, {".type": "podkop_sub", "cron": "broken"}):
            self.write_db({"podkop_sub": {"config": config} if config else {}})
            self.assertFalse(self.call("update_cron"))
            self.assertFalse(self.call("cron_status"))
        self._script(Path(self.stub, "bin/uci"), "#!/bin/sh\nexit 1\n")
        self.assertFalse(self.call("update_cron"))
        self.assertFalse(self.call("cron_status"))
        self.assertFalse(self.log("instance"))
        self.assertEqual(self.tab.read_bytes(), self.before)

    def test_old_cron_call_is_inert_even_after_mode_change(self):
        # sh -c из старой строки и его родитель crond (Linux /proc).
        parent = Path(self.root, "proc", str(os.getpid()))
        parent.mkdir(parents=True)
        (parent / "comm").write_text("sh\n")
        (parent / "cmdline").write_bytes(b"sh\x00-c\x00/usr/libexec/podkop_sub_service sync >/dev/null 2>&1 # podkop_sub_sync\x00")
        (parent / "status").write_text("PPid:\t4\n")
        daemon = Path(self.root, "proc/4")
        daemon.mkdir()
        (daemon / "comm").write_text("crond\n")
        (daemon / "status").write_text("PPid:\t1\n")
        self.assertEqual(self.run_svc("sync").returncode, 0)
        self.assertFalse(self.log("podkop.log"))
        (parent / "cmdline").write_bytes(b"sh\x00-c\x00/usr/libexec/podkop_sub_service sync >/dev/null 2>&1\x00")
        self.assertEqual(self.run_svc("sync").returncode, 0)
        self.assertFalse(self.log("podkop.log"))
        # Старый crond также может быть прямым родителем после exec в ash.
        (parent / "comm").write_text("crond\n")
        self.assertEqual(self.run_svc("sync").returncode, 0)
        self.assertFalse(self.log("podkop.log"))
        self.assertEqual(self.run_svc("sync", "now").returncode, 0)
        self.assertTrue(self.log("podkop.log"))

    def test_wall_clock_slots_and_stale_timer(self):
        # Идём по контрольным минутам без ожидания. Повтор одного момента
        # проверяет, что таймер не дублирует запуск после возврата из sync.
        self.svc.unlink()
        self._script(self.svc, """#!/bin/sh
case "$1" in
    schedule_mode) cat "$STUB/mode" ;;
    sync) echo "$2" >> "$STUB/fired" ;;
esac
""")
        self._script(Path(self.stub, "bin/date"), """#!/bin/sh
case "$1" in
  '+%Y%j%H%M') echo 20260012359 ;;
  *) [ -s "$STUB/clock" ] || exit 1
     head -1 "$STUB/clock"
     sed '1d' "$STUB/clock" > "$STUB/next" && mv "$STUB/next" "$STUB/clock" ;;
esac
""")
        for mode, active, expected in (("6", "6", 4), ("12", "12", 2), ("24", "24", 1),
                                       ("6", "0", 0), ("24", "error", 0)):
            with self.subTest(mode=mode, active=active):
                Path(self.stub, "mode").write_text(active)
                Path(self.stub, "fired").write_text("")
                hours = ("00:00", "00:00", "04:00", "04:08", "06:00", "12:00", "18:00")
                Path(self.stub, "clock").write_text("".join(
                    "2026002%s %s 08\n" % (h.replace(":", ""), h) for h in hours))
                self.assertEqual(self.run_svc("timer", mode).returncode, 1, "конец подставных часов")
                self.assertEqual(self.log("fired"), ["scheduled"] * expected)

    def test_remove_stops_private_timer_and_preserves_every_cron_line(self):
        # Подменяем абсолютные пути в настоящем prerm для запуска на Mac.
        body = PackageScriptTests._prerm(self).replace("/etc/", self.root + "/etc/")
        self._script(self.init, '#!/bin/sh\necho "$1" >> "$STUB/remove.log"\n')
        p = subprocess.run(["sh", "-c", body], env=self.env)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(self.log("remove.log"), ["stop", "disable"])
        self.assertEqual(self.tab.read_bytes(), self.before)
        self.assertFalse(self.log("cron.log"))


class UpdateTests(SyncEnv):
    """Кнопка «Обновить» в LuCI: проверка версии в GitHub Release и установка пакета."""

    def setUp(self):
        super().setUp()
        b = os.path.join(self.stub, "bin")
        # apk-система: менеджер с базой; установка пишет аргументы и копирует пакет «в систему»
        os.makedirs(os.path.join(self.root, "lib", "apk", "db"))
        self._script(os.path.join(b, "apk"),
                     '#!/bin/sh\necho "apk $*" >> "$STUB/pm.log"\n'
                     '[ "$1" = add ] || exit 0\n[ -f "$STUB/pm_fail" ] && { echo "ERROR: unable to install"; exit 2; }\n'
                     '[ -f "$STUB/pm_noop" ] && exit 0\n'
                     'for a; do case "$a" in *.apk) cp "$a" "$STUB/installed.apk"; '
                     'cp "$a" "$PODKOP_SUB_ROOT/usr/libexec/podkop_sub_service" ;; esac; done\nexit 0\n')
        self.env["PODKOP_SUB_UPD_BASE"] = "https://gh.test/latest"
        self.publish("1.2.2-r30")

    @staticmethod
    def pkg_body(version):
        """«Пакет» = установленный скрипт с этой версией (заглушка apk кладёт его на место)."""
        v, r = version.split("-r")
        return ('VERSION="%s"\nRELEASE="%s"\n' % (v, r)).encode()

    def publish(self, version, body=None, sha=None):
        body = self.pkg_body(version) if body is None else body
        import hashlib
        with open(os.path.join(self.stub, "subs", "luci-app-podkop-sync.apk"), "wb") as f:
            f.write(body)
        with open(os.path.join(self.stub, "subs", "luci-app-podkop-sync.apk.info"), "w") as f:
            f.write("version=%s\nsha256=%s\n" % (version, sha or hashlib.sha256(body).hexdigest()))

    def set_release(self, rel):
        """Исходная версия в сценариях обновления не зависит от версии в рабочем дереве."""
        import re
        with open(SERVICE, encoding="utf-8") as f:
            src = f.read()
        src = re.sub(r'^VERSION=.*$', 'VERSION="1.2.2"', src, count=1, flags=re.M)
        svc = os.path.join(self.root, "svc_copy")
        with open(svc, "w", encoding="utf-8") as f:
            f.write(re.sub(r'^RELEASE=.*$', 'RELEASE="%s"' % rel, src, count=1, flags=re.M))
        return svc

    def run_copy(self, svc, *args):
        return subprocess.run(["sh", svc] + list(args), env=self.env, capture_output=True, text=True, timeout=60)

    def check(self, rel):
        r = self.run_copy(self.set_release(rel), "check_update")
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def wait_update(self, svc):
        import time
        for _ in range(600):                   # до 30 с: CI-машины бывают медленными
            st = json.loads(self.run_copy(svc, "update_status").stdout)
            if st["state"] != "running":
                return st
            time.sleep(0.05)
        self.fail("установка не закончилась")

    def test_upgrade_from_previous_minor_release(self):
        self.publish("1.3.0-r1")
        result = self.check("28")
        self.assertEqual((result["current"], result["latest"], result["available"]),
                         ("1.2.2-r28", "1.3.0-r1", True))

    def test_newer_release_is_offered(self):
        r = self.check("25")
        self.assertEqual((r["current"], r["latest"], r["available"], r["error"]), ("1.2.2-r25", "1.2.2-r30", True, ""))

    def test_same_or_older_release_is_not_offered(self):
        self.assertFalse(self.check("30")["available"])
        self.assertFalse(self.check("31")["available"])

    def test_release_number_compares_as_number(self):
        self.publish("1.2.2-r100", b"x")
        self.assertTrue(self.check("99")["available"], "r100 новее r99, а не «меньше» как строка")
        self.publish("1.10.0-r1", b"x")
        self.assertTrue(self.check("99")["available"], "1.10 новее 1.2")

    def test_dev_build_is_offered_any_release(self):
        r = self.check("dev")
        self.assertEqual(r["current"], "1.2.2-dev")
        self.assertTrue(r["available"])

    def test_no_network_is_reported(self):
        self.flag("net_down")
        r = self.check("25")
        self.assertFalse(r["available"])
        self.assertIn("GitHub", r["error"])

    def test_garbage_info_is_rejected(self):
        with open(os.path.join(self.stub, "subs", "luci-app-podkop-sync.apk.info"), "w") as f:
            f.write('version=1.2.2-r30";rm -rf /\nsha256=zz\n')
        r = self.check("25")
        self.assertFalse(r["available"])
        self.assertTrue(r["error"])

    def test_only_https_with_size_limit(self):
        self.check("25")
        line = self.log("curl.log")[-1]
        self.assertIn("--proto =https", line)
        self.assertIn("--proto-redir =https", line)
        self.assertIn("--max-filesize", line)
        self.assertTrue(line.endswith("-- https://gh.test/latest/luci-app-podkop-sync.apk.info"))

    def test_update_installs_checked_package(self):
        svc = self.set_release("25")
        self.assertEqual(json.loads(self.run_copy(svc, "update").stdout), {"started": True})
        st = self.wait_update(svc)
        self.assertEqual(st["state"], "done", st)
        self.assertIn("1.2.2-r30", st["message"])
        with open(os.path.join(self.stub, "installed.apk"), "rb") as f:
            self.assertEqual(f.read(), self.pkg_body("1.2.2-r30"))
        self.assertTrue(any(l.startswith("apk add --allow-untrusted ") for l in self.log("pm.log")))
        # за собой не оставляет ни блокировки, ни копии скрипта, ни пакета
        # («done» пишется до выхода процесса — уборка идёт следом, ждём её)
        import time
        lock = os.path.join(self.root, "tmp", "podkop_sub_update.lock")
        for _ in range(400):
            if not os.path.exists(lock):
                break
            time.sleep(0.05)
        self.assertFalse(os.path.exists(lock))
        left = sorted(os.listdir(os.path.join(self.root, "tmp", "podkop_sub_update")))
        self.assertEqual(left, ["state"])
        self.assertEqual([n for n in os.listdir(os.path.join(self.root, "tmp")) if n.startswith("podkop_sub_upd.")], [],
                         "рабочий каталог с копией скрипта и пакетом удалён")

    def test_checksum_mismatch_is_not_installed(self):
        self.publish("1.2.2-r30", sha="0" * 64)
        svc = self.set_release("25")
        self.run_copy(svc, "update")
        st = self.wait_update(svc)
        self.assertEqual(st["state"], "error")
        self.assertIn("не совпал", st["message"])
        self.assertFalse(os.path.exists(os.path.join(self.stub, "installed.apk")))
        self.assertFalse(any(l.startswith("apk add") for l in self.log("pm.log")))

    def test_failed_install_is_reported(self):
        self.flag("pm_fail")
        svc = self.set_release("25")
        self.run_copy(svc, "update")
        st = self.wait_update(svc)
        self.assertEqual(st["state"], "error")
        self.assertIn("unable to install", st["message"])

    def test_second_update_while_running_is_refused(self):
        svc = self.set_release("25")
        lock = os.path.join(self.root, "tmp", "podkop_sub_update.lock")
        os.makedirs(lock)
        # живой процесс, похожий на установку: на Linux скрипт сверяет /proc/<pid>/cmdline
        p = subprocess.Popen(["sh", "-c", "sleep 30; :", "/tmp/podkop_sub_upd.X/run.sh", "update_run"])
        try:
            with open(os.path.join(lock, "pid"), "w") as f:
                f.write(str(p.pid))
            self.assertEqual(json.loads(self.run_copy(svc, "update").stdout), {"started": False, "running": True})
        finally:
            p.kill(); p.wait()
        # процесс умер — блокировка брошена, новая установка запускается
        self.assertEqual(json.loads(self.run_copy(svc, "update").stdout), {"started": True})
        self.assertEqual(self.wait_update(svc)["state"], "done")

    def test_noop_install_is_not_reported_as_done(self):
        """Менеджер ответил «успех», но плагин не заменил (та же версия, отказ откатываться)."""
        self.flag("pm_noop")
        with open(os.path.join(self.root, "usr", "libexec", "podkop_sub_service"), "wb") as f:
            f.write(self.pkg_body("1.2.2-r25"))
        svc = self.set_release("dev")
        self.run_copy(svc, "update")
        st = self.wait_update(svc)
        self.assertEqual(st["state"], "error")
        self.assertIn("1.2.2-r25 вместо 1.2.2-r30", st["message"])

    def test_release_being_published_is_explained(self):
        """Описания в релизе нет (HTTP-ошибка) — не «проверьте интернет», а «публикуется»."""
        os.remove(os.path.join(self.stub, "subs", "luci-app-podkop-sync.apk.info"))
        self.assertIn("публикуется", self.check("25")["error"])

    def test_opkg_system_gets_ipk(self):
        import shutil as sh
        sh.rmtree(os.path.join(self.root, "lib", "apk"))
        b = os.path.join(self.stub, "bin")
        os.remove(os.path.join(b, "apk"))
        self._script(os.path.join(b, "opkg"),
                     '#!/bin/sh\necho "opkg $*" >> "$STUB/pm.log"\n[ "$1" = install ] || exit 0\n'
                     'cp "$2" "$PODKOP_SUB_ROOT/usr/libexec/podkop_sub_service"\nexit 0\n')
        import hashlib
        body = self.pkg_body("1.2.2-r30")
        with open(os.path.join(self.stub, "subs", "luci-app-podkop-sync.ipk"), "wb") as f:
            f.write(body)
        with open(os.path.join(self.stub, "subs", "luci-app-podkop-sync.ipk.info"), "w") as f:
            f.write("version=1.2.2-r30\nsha256=%s\n" % hashlib.sha256(body).hexdigest())
        self.assertTrue(self.check("25")["available"])
        self.assertTrue(self.log("curl.log")[-1].endswith("/luci-app-podkop-sync.ipk.info"))
        svc = self.set_release("25")
        self.run_copy(svc, "update")
        self.assertEqual(self.wait_update(svc)["state"], "done")
        inst = [l for l in self.log("pm.log") if l.startswith("opkg install ")]
        self.assertEqual(len(inst), 1)
        self.assertTrue(inst[0].endswith("/luci-app-podkop-sync.ipk"))

    def test_foreign_process_with_reused_pid_does_not_block(self):
        """Установку убили без уборки, её pid занял чужой процесс — блокировка брошена."""
        if not os.path.exists("/proc/self/cmdline"):
            self.skipTest("нет /proc (не Linux)")
        svc = self.set_release("25")
        lock = os.path.join(self.root, "tmp", "podkop_sub_update.lock")
        os.makedirs(lock)
        p = subprocess.Popen(["sleep", "30"])
        try:
            with open(os.path.join(lock, "pid"), "w") as f:
                f.write(str(p.pid))
            self.assertEqual(json.loads(self.run_copy(svc, "update").stdout), {"started": True})
            self.assertEqual(self.wait_update(svc)["state"], "done")
        finally:
            p.kill(); p.wait()

    def test_status_idle_and_interrupted(self):
        svc = self.set_release("25")
        self.assertEqual(json.loads(self.run_copy(svc, "update_status").stdout)["state"], "idle")
        d = os.path.join(self.root, "tmp", "podkop_sub_update")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "state"), "w") as f:
            f.write('{"state":"running","message":"Установка…","version":"1.2.2-r30"}\n')
        st = json.loads(self.run_copy(svc, "update_status").stdout)
        self.assertEqual(st["state"], "error")
        self.assertIn("прервалось", st["message"])


if __name__ == "__main__":
    unittest.main()
