#!/usr/bin/env python3
"""tlog-web - local-only web viewer for tlog sessions.

* Binds to 127.0.0.1 ONLY (there is deliberately no --host option).
* Access needs a private link (random token, new every launch) printed in the terminal that started
  the server - nothing to remember, no default password. `--password-login` switches to a username/
  password login instead (first run creates hacker/hacker and forces a change prompt).
* Never reads or writes anything outside the tlog sessions dir and ~/.config/tlog.
* Never makes outbound network requests; all JS/CSS is vendored in ./static.
* Original session logs are never rewritten (the only write is appending a closing
  `session_end` record when you recover an interrupted session). Redaction is a derived view driven
  by <session>/redactions.json.

Python 3.8+, standard library only.
"""
import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import hmac
import http.cookies
import http.server
import json
import os
import re
import secrets
import signal
import socket
import socketserver
import sys
import threading
import time
import urllib.parse
import webbrowser

__version__ = "0.1.0"

BIND_ADDR = "127.0.0.1"                      # loopback only - not configurable
DEFAULT_PORT = 8731
DEFAULT_DIR = os.path.expanduser("~/tlog-sessions")
CONFIG_DIR = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), "tlog")
AUTH_PATH = os.path.join(CONFIG_DIR, "web_auth.json")
STATIC_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "static")
GENESIS = "0" * 64
PBKDF2_ITERS = 600_000
COOKIE = "tlog_sid"
SESSION_IDLE = 4 * 3600
SESSION_MAX = 12 * 3600
SID_RE = re.compile(r"[A-Za-z0-9._-]{1,200}")


class HttpError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status, self.msg = status, msg


# --------------------------------------------------------------------------
# text helpers (kept in sync with `tlog`)
# --------------------------------------------------------------------------
ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b[()][0-9A-Za-z]"
    r"|\x1b[=>78]"
    r"|\x1b[@-Z\\-_]")


def plain(s):
    s = s.replace("\r\n", "\n")
    s = ANSI_RE.sub("", s)
    while re.search(r"[^\x08]\x08", s):
        s = re.sub(r"[^\x08]\x08", "", s)
    out = []
    for line in s.split("\n"):
        if "\r" in line:
            line = next((x for x in reversed(line.split("\r")) if x), "")
        out.append(line)
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", "\n".join(out))


def canonical(rec):
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# --------------------------------------------------------------------------
# authentication
# --------------------------------------------------------------------------
class AuthStore:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.data = None
        self.created_default = False
        self.load()

    def load(self):
        try:
            with open(self.path) as f:
                d = json.load(f)
            for k in ("username", "salt", "iterations", "hash", "must_change"):
                if k not in d:
                    raise ValueError
            self.data = d
        except (OSError, ValueError):
            self.reset()

    def _derive(self, pw, salt, iters):
        return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iters)

    def set_credentials(self, user, pw, must_change):
        salt = os.urandom(16)
        d = {"username": user, "salt": base64.b64encode(salt).decode(),
             "iterations": PBKDF2_ITERS,
             "hash": base64.b64encode(self._derive(pw, salt, PBKDF2_ITERS)).decode(),
             "must_change": must_change}
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(d, f)
        os.replace(tmp, self.path)
        self.data = d

    def reset(self):
        self.set_credentials("hacker", "hacker", True)
        self.created_default = True

    def check(self, user, pw):
        d = self.data
        got = self._derive(pw, base64.b64decode(d["salt"]), d["iterations"])
        good_pw = hmac.compare_digest(got, base64.b64decode(d["hash"]))
        good_user = hmac.compare_digest(user.encode(), d["username"].encode())
        return good_pw and good_user

    @property
    def username(self):
        return self.data["username"]

    @property
    def must_change(self):
        return bool(self.data["must_change"])


class Throttle:
    """Global login throttle (every client is 127.0.0.1)."""
    def __init__(self):
        self.fails = 0
        self.locked_until = 0.0
        self.lock = threading.Lock()

    def wait_time(self):
        with self.lock:
            return max(0.0, self.locked_until - time.time())

    def fail(self):
        with self.lock:
            self.fails += 1
            if self.fails >= 5:
                self.locked_until = time.time() + min(900, 30 * 2 ** (self.fails - 5))

    def ok(self):
        with self.lock:
            self.fails = 0
            self.locked_until = 0.0


class WebSessions:
    def __init__(self):
        self.s = {}
        self.lock = threading.Lock()

    def create(self, user):
        tok, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        now = time.time()
        with self.lock:
            self.s[tok] = {"user": user, "csrf": csrf, "created": now, "last": now}
        return tok, csrf

    def get(self, tok):
        if not tok:
            return None
        now = time.time()
        with self.lock:
            s = self.s.get(tok)
            if not s:
                return None
            if now - s["last"] > SESSION_IDLE or now - s["created"] > SESSION_MAX:
                del self.s[tok]
                return None
            s["last"] = now
            return s

    def destroy(self, tok):
        with self.lock:
            self.s.pop(tok, None)

    def destroy_all_except(self, keep):
        with self.lock:
            for k in [k for k in self.s if k != keep]:
                del self.s[k]


# --------------------------------------------------------------------------
# redaction engine
# --------------------------------------------------------------------------
Q = r"""'[^']*'|"[^"]*"|\S+"""
BUILTINS = [
    # id, label, description, default-on, pattern (group 1 is what gets redacted)
    ("password-long", "PASSWORD", "--password / --pass / --passwd flags", True,
     r"(?i)--(?:password|passwd|pass|pwd)(?:=|\s+)(?!-)(" + Q + ")"),
    ("password-short", "PASSWORD", "-pSECRET (attached, e.g. mysql); skips nmap-style port lists", True,
     r"(?<![\w-])-p(?![\d,\-TUS:]*(?:\s|$))(" + Q + ")"),
    ("password-tools", "PASSWORD", "-p VALUE for hydra, sshpass, netexec/cme, evil-winrm, smbmap; /p: for xfreerdp", True,
     r"(?i)\b(?:hydra|sshpass|crackmapexec|cme|netexec|nxc|evil-winrm|smbmap)\b[^\n|;&]*?\s-p\s+(" + Q + r")"
     r"|(?i:/p:)(" + Q + ")"),
    ("url-creds", "PASSWORD", "user:password@ inside URLs", True,
     r"(?i)\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s@/]+)@"),
    ("curl-user", "PASSWORD", "curl -u user:password / --user", True,
     r"(?i)(?:\s-u|\s--user)(?:=|\s+)['\"]?[^\s:'\"]+:([^\s'\"]+)"),
    ("impacket-target", "PASSWORD", "domain/user:password@host and smbclient -U user%password", True,
     r"\b[\w.-]+/[\w.$-]+:([^\s@]+)@[\w.-]+|-U\s+[^\s%]+%(\S+)"),
    ("auth-header", "AUTH-HEADER", "Authorization: Bearer/Basic/Token ...", True,
     r"(?i)authorization:\s*(?:(?:bearer|basic|token|negotiate)\s+)?([^\s'\"\\]+)"),
    ("cookie", "COOKIE", "Cookie / Set-Cookie header values", True,
     r"(?i)\b(?:set-)?cookie:\s*([^\r\n'\"]+)"),
    ("aws-key", "AWS-KEY", "AWS access key IDs and secret keys", True,
     r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b|(?i:aws_secret_access_key)[\"'\s:=]+([A-Za-z0-9/+=]{40})"),
    ("private-key", "PRIVATE-KEY", "PEM private key blocks", True,
     r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)"),
    ("ntlm-hash", "NTLM-HASH", "LM:NT hashes and pass-the-hash -H values", True,
     r"\b([a-fA-F0-9]{32}:[a-fA-F0-9]{32})\b|(?:\s-H\s+)(?:[a-fA-F0-9]{32}:)?([a-fA-F0-9]{32})\b"),
    ("netntlm", "NETNTLM", "Net-NTLMv1/v2 challenge-response (Responder style)", True,
     r"\b([^\s:]+::[^\s:]*:[a-fA-F0-9]{16}:[a-fA-F0-9]{32}:[a-fA-F0-9]{20,})"),
    ("kerberos-hash", "KERBEROS-HASH", "$krb5tgs$ / $krb5asrep$ hashes", True,
     r"(\$krb5(?:tgs|asrep|pa)\$[^\s]+)"),
    ("crypt-hash", "SHADOW-HASH", "Unix crypt hashes ($1$, $5$, $6$, $y$, bcrypt)", True,
     r"(\$(?:1|2[abxy]?|5|6|y|7)\$[./A-Za-z0-9$,=-]{8,})"),
    ("jwt", "JWT", "JSON Web Tokens", True,
     r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+)"),
    ("api-tokens", "API-TOKEN", "GitHub, Slack and Google API tokens", True,
     r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b"),
    ("generic-secret", "SECRET", "password= / secret: / api_key= / token= style assignments", True,
     r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|client[_-]?secret)\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;&]+)"),
    ("ipv4", "IP", "IPv4 addresses (off by default)", False,
     r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b"),
    ("email", "EMAIL", "Email addresses (off by default)", False,
     r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"),
    ("hex32", "HASH32", "Any bare 32-hex string, e.g. NT/MD5 (off by default)", False,
     r"\b([a-fA-F0-9]{32})\b"),
]
BUILTIN_COMPILED = {b[0]: re.compile(b[4]) for b in BUILTINS}
BLOCK_KEEP = "\r\n\t\x07\x08"


class Rule:
    def __init__(self, rid, label, regex, label_map=None):
        self.id, self.label, self.regex, self.label_map = rid, label, regex, label_map


def validate_config(cfg):
    """Return a sanitised redaction config or raise HttpError(400)."""
    if not isinstance(cfg, dict):
        raise HttpError(400, "config must be an object")
    mode = cfg.get("mode", "token")
    if mode not in ("token", "block"):
        raise HttpError(400, "mode must be 'token' or 'block'")
    builtins = cfg.get("builtins", {})
    if not isinstance(builtins, dict):
        raise HttpError(400, "builtins must be an object")
    clean_b = {k: bool(v) for k, v in builtins.items() if k in BUILTIN_COMPILED}
    rules = cfg.get("rules", [])
    if not isinstance(rules, list) or len(rules) > 500:
        raise HttpError(400, "rules must be a list (max 500)")
    clean_r = []
    for r in rules:
        if not isinstance(r, dict):
            raise HttpError(400, "bad rule")
        typ = r.get("type")
        pat = r.get("pattern")
        if typ not in ("literal", "regex", "instance", "keep") or not isinstance(pat, str) \
                or not pat or len(pat) > 10000:
            raise HttpError(400, "rule needs type literal|regex|instance|keep and a pattern (max 10000 chars)")
        label = re.sub(r"[^A-Za-z0-9-]+", "-", str(r.get("label") or "CUSTOM")).strip("-").upper()[:24] or "CUSTOM"
        rule = {"id": str(r.get("id") or secrets.token_hex(4))[:16], "type": typ, "pattern": pat,
                "label": label, "ignore_case": bool(r.get("ignore_case")),
                "enabled": bool(r.get("enabled", True))}
        if typ in ("instance", "keep"):      # one specific occurrence, identified by the text around it
            rule.update({"before": str(r.get("before", ""))[:64], "after": str(r.get("after", ""))[:64],
                         "bol": bool(r.get("bol")), "eol": bool(r.get("eol"))})
        try:
            compile_custom(rule)
        except re.error as e:
            raise HttpError(400, "invalid regex: %s" % e)
        clean_r.append(rule)
    try:
        pmin = max(3, min(32, int(cfg.get("propagate_min", 4))))
    except (TypeError, ValueError):
        pmin = 4
    return {"version": 1, "mode": mode, "propagate": bool(cfg.get("propagate", True)),
            "propagate_min": pmin, "builtins": clean_b, "rules": clean_r}


def compile_custom(r):
    flags = re.I if r.get("ignore_case") else 0
    if r["type"] in ("instance", "keep"):
        pre = ("(?<=" + re.escape(r.get("before", "")) + ")") if r.get("before") else \
              (r"(?<![^\n])" if r.get("bol") else "")
        post = ("(?=" + re.escape(r.get("after", "")) + ")") if r.get("after") else \
               (r"(?=\n|\Z)" if r.get("eol") else "")
        return re.compile(pre + "(" + re.escape(r["pattern"]) + ")" + post, flags)
    if r["type"] == "literal":
        parts = [re.escape(p) for p in r["pattern"].replace("\r\n", "\n").split("\n")]
        return re.compile("(" + r"\r?\n".join(parts) + ")", flags)
    return re.compile(r["pattern"], flags)


class RuleSet(list):
    """Redaction rules plus `keeps`: compiled exceptions for specific instances that must stay visible."""
    keeps = ()
    keep_specs = ()


def loose_keeps(specs):
    """For the on-screen coverage check: after redaction the text around a deliberately kept
    instance has changed (neighbours became tokens), so match on either side's context."""
    out = []
    for r in specs:
        v = re.escape(r["pattern"])
        if r.get("before"):
            out.append(re.compile("(?<=" + re.escape(r["before"]) + ")(" + v + ")"))
        if r.get("after"):
            out.append(re.compile("(" + v + ")(?=" + re.escape(r["after"]) + ")"))
        if not r.get("before") and not r.get("after"):
            out.append(compile_custom(r))
    return tuple(out)


def build_rules(cfg):
    rules, keeps, specs = RuleSet(), [], []
    for bid, label, _d, default, _p in BUILTINS:
        if cfg.get("builtins", {}).get(bid, default):
            rules.append(Rule(bid, label, BUILTIN_COMPILED[bid]))
    for r in cfg.get("rules", []):
        if not r.get("enabled", True):
            continue
        if r["type"] == "keep":
            keeps.append(compile_custom(r))
            specs.append(r)
        else:
            rules.append(Rule(r["id"], r["label"], compile_custom(r)))
    rules.keeps = tuple(keeps)
    rules.keep_specs = tuple(specs)
    return rules


def is_redacted_value(v):
    return v.startswith("<REDACTED-") or (v and set(v) <= {"\u2588", "\r", "\n"})


def find_matches(text, rules, with_kept=False):
    """Non-overlapping matches [(start, end, label)]. Instances covered by a 'keep' rule are left out
    (or returned with kept=True when with_kept)."""
    found = []
    for rule in rules:
        for m in rule.regex.finditer(text):
            g = None
            if m.re.groups:
                for i in range(1, m.re.groups + 1):
                    if m.group(i):
                        g = i
                        break
                if g is None:
                    continue
            s, e = (m.start(g), m.end(g)) if g else (m.start(), m.end())
            if e <= s or is_redacted_value(text[s:e]):
                continue
            label = rule.label_map.get(text[s:e], rule.label) if rule.label_map else rule.label
            found.append((s, e, label))
    found.sort(key=lambda t: (t[0], -(t[1] - t[0])))
    out, last = [], 0
    for s, e, label in found:
        if s >= last:
            out.append((s, e, label))
            last = e
    kept = set()
    for rx in getattr(rules, "keeps", ()):
        for m in rx.finditer(text):
            kept.add((m.start(1), m.end(1)))
    if with_kept:
        return [(s, e, l, (s, e) in kept) for s, e, l in out]
    return [(s, e, l) for s, e, l in out if (s, e) not in kept]


class Numbering:
    """Stable (label, secret value) -> n mapping. Persisted as keyed hashes, never plaintext,
    so the same secret gets the same token in every view, screenshot and server restart."""
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.salt, self.labels = secrets.token_hex(16), {}
        try:
            with open(path) as f:
                d = json.load(f)
            self.salt, self.labels = d["salt"], d["labels"]
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def token(self, label, value):
        key = hmac.new(self.salt.encode(), (label + "\0" + value).encode("utf-8", "replace"),
                       "sha256").hexdigest()[:24]
        with self.lock:
            tab = self.labels.setdefault(label, {})
            n = tab.get(key)
            if n is None:
                n = max(tab.values(), default=0) + 1
                tab[key] = n
                self._save()
        return "<REDACTED-%s-%d>" % (label, n)

    def _save(self):
        tmp = self.path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"salt": self.salt, "labels": self.labels}, f)
            os.replace(tmp, self.path)
        except OSError:
            pass


def redact(raw, rules, numbering, mode):
    """Redact `raw` (may contain ANSI). Escape sequences inside a match are kept."""
    if not raw or not rules:
        return raw
    segs, pos = [], 0
    for m in ANSI_RE.finditer(raw):
        if m.start() > pos:
            segs.append((False, raw[pos:m.start()]))
        segs.append((True, m.group()))
        pos = m.end()
    if pos < len(raw):
        segs.append((False, raw[pos:]))
    ptext = "".join(t for esc, t in segs if not esc)
    matches = find_matches(ptext, rules)
    if not matches:
        return raw
    out, ppos, mi = [], 0, 0
    for esc, text in segs:
        if esc:
            out.append(text)
            continue
        seg_start, seg_end = ppos, ppos + len(text)
        cur = seg_start
        while cur < seg_end:
            while mi < len(matches) and matches[mi][1] <= cur:
                mi += 1
            if mi == len(matches) or matches[mi][0] >= seg_end:
                out.append(text[cur - seg_start:])
                cur = seg_end
                break
            s, e, label = matches[mi]
            if s > cur:
                out.append(text[cur - seg_start:s - seg_start])
                cur = s
            upto = min(e, seg_end)
            part = text[cur - seg_start:upto - seg_start]
            if mode == "block":
                out.append("".join(c if c in BLOCK_KEEP else "\u2588" for c in part))
            elif cur == s:
                out.append(numbering.token(label, ptext[s:e]))
            cur = upto
        ppos = seg_end
    return "".join(out)


def marker_regex(header):
    """Regex for the tlog prompt marker at the start of a line, built from the session header."""
    o = (header or {}).get("options", {})
    m = o.get("marker_effective") or o.get("marker") or "[LOG]"
    if "{time}" in m:
        parts, rx = m.split("{time}"), ""
        for i, part in enumerate(parts):
            rx += re.escape(part)
            if i < len(parts) - 1:
                rx += r"[^\n]*?" if parts[i + 1] else r"\S+(?: \S+)?"
    elif m.endswith("]"):
        rx = re.escape(m[:-1]) + r"(?: [^\]\n]*)?\]"      # recorded before marker_effective existed
    else:
        rx = re.escape(m)
    return re.compile(r"^(?:" + rx + r"|\[PAUSED\]) ?", re.M)


def instance_anchors(text, s, e, n=16):
    """The text just before/after text[s:e] on its line: what makes THIS occurrence identifiable."""
    ls = text.rfind("\n", 0, s) + 1
    le = text.find("\n", e)
    le = len(text) if le < 0 else le
    before, after = text[max(ls, s - n):s], text[e:min(le, e + n)]
    return {"before": before, "after": after, "bol": (not before and s == ls), "eol": (not after and e == le)}


def screen_edits(text, rules, numbering, mode, marker_rx):
    """Edits [(start, end, replacement)] over the final on-screen text (code-point offsets),
    plus the values that occur more than once so the UI can offer per-instance control."""
    edits = []
    if marker_rx:
        for m in marker_rx.finditer(text):
            s, e = m.start(), m.end()
            nl = text.find("\n", e)
            if nl >= 0 and text[e:nl].strip() == "":        # marker alone on its line: drop the line
                e = nl + 1
            edits.append((s, e, "", "marker"))
    n_red, groups = 0, {}
    if rules:
        taken = [(s, e) for s, e, _r, _k in edits]
        for s, e, label, kept in find_matches(text, rules, with_kept=True):
            if any(s < te and e > ts for ts, te in taken):
                continue
            groups.setdefault((label, text[s:e]), []).append((s, e, kept))
            if kept:
                continue
            if mode == "block":
                repl = "".join(c if c == "\n" else "\u2588" for c in text[s:e])
            else:
                repl = numbering.token(label, text[s:e])
            edits.append((s, e, repl, "redact"))
            n_red += 1
    edits.sort(key=lambda t: t[0])
    dots = "\u2022\u2022\u2022"
    out_groups = []
    for (label, value), inst in groups.items():
        if len(inst) < 2:
            continue
        items = []
        for s, e, kept in inst[:40]:
            ls = text.rfind("\n", 0, s) + 1
            le = text.find("\n", e)
            le = len(text) if le < 0 else le
            pre = text[max(ls, s - 14):s].replace(value, dots)
            post = text[e:min(le, e + 14)].replace(value, dots)
            items.append({"s": s, "e": e, "redacted": not kept,
                          "ctx": ("\u2026" if s - 14 > ls else "") + pre + "\u27e6" + dots + "\u27e7"
                                 + post + ("\u2026" if e + 14 < le else "")})
        out_groups.append({"label": label, "count": len(inst), "instances": items})
    return {"edits": [[s, e, r] for s, e, r, _k in edits], "redactions": n_red,
            "stripped": len(edits) - n_red, "groups": out_groups[:12]}


# --------------------------------------------------------------------------
# session data
# --------------------------------------------------------------------------
class SessionData:
    def __init__(self, path):
        self.path = path
        st = os.stat(path)
        self.version = (st.st_mtime_ns, st.st_size)
        self.header, self.end, self.commands = {}, None, []
        self.by_id = {}
        self.plain_cache = {}
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                t = r.get("type")
                if t == "session":
                    self.header = r
                elif t == "command":
                    self.commands.append(r)
                    self.by_id[r["id"]] = r
                elif t == "session_end":
                    self.end = r

    def plain_output(self, rec):
        p = self.plain_cache.get(rec["id"])
        if p is None:
            p = self.plain_cache[rec["id"]] = plain(rec.get("output", ""))
        return p


class Store:
    def __init__(self, base):
        self.base = base
        self.cache = {}
        self.num_cache = {}
        self.numbers = {}
        self.lock = threading.Lock()

    def numbering_for(self, sid):
        d = self.dir_for(sid)
        with self.lock:
            n = self.numbers.get(sid)
            if n is None:
                n = self.numbers[sid] = Numbering(os.path.join(d, "redactions.numbers.json"))
            return n

    def dir_for(self, sid):
        if not SID_RE.fullmatch(sid):
            raise HttpError(404, "no such session")
        d = os.path.join(self.base, sid)
        if not os.path.isfile(os.path.join(d, "session.jsonl")) or \
                os.path.dirname(os.path.realpath(d)) != os.path.realpath(self.base):
            raise HttpError(404, "no such session")
        return d

    def get(self, sid):
        d = self.dir_for(sid)
        path = os.path.join(d, "session.jsonl")
        st = os.stat(path)
        ver = (st.st_mtime_ns, st.st_size)
        with self.lock:
            sd = self.cache.get(sid)
            if sd is None or sd.version != ver:
                sd = self.cache[sid] = SessionData(path)
            return sd

    def list(self):
        out = []
        try:
            names = sorted(os.listdir(self.base), reverse=True)
        except OSError:
            return out
        for n in names:
            p = os.path.join(self.base, n, "session.jsonl")
            if not SID_RE.fullmatch(n) or not os.path.isfile(p):
                continue
            try:
                sd = self.get(n)
            except (OSError, HttpError):
                continue
            h = sd.header
            out.append({"id": n, "name": h.get("name", n), "start": h.get("start"),
                        "user": h.get("user"), "host": h.get("host"),
                        "tags": h.get("tags", {}), "commands": len(sd.commands),
                        "ended": sd.end is not None,
                        "status": session_status(os.path.join(self.base, n), sd.end is not None)})
        return out

    # -- redaction config -------------------------------------------------
    def rcfg_path(self, sid):
        return os.path.join(self.dir_for(sid), "redactions.json")

    def load_cfg(self, sid):
        try:
            with open(self.rcfg_path(sid)) as f:
                return validate_config(json.load(f))
        except (OSError, ValueError, HttpError):
            return {"version": 1, "mode": "token", "propagate": True, "propagate_min": 4,
                    "builtins": {}, "rules": []}

    def save_cfg(self, sid, cfg):
        p = self.rcfg_path(sid)
        tmp = p + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(cfg, f, indent=1)
        os.replace(tmp, p)

    def prepare(self, sid, sd, cfg, rules):
        """Return (numbering, full_rules). full_rules = rules + propagated secret values."""
        numbering = self.numbering_for(sid)
        fp = hashlib.sha256(canonical({"c": cfg})).hexdigest()
        key = (sid, fp)
        with self.lock:
            hit = self.num_cache.get(key)
            if hit and hit[0] == sd.version:
                return numbering, hit[1]
            if len(self.num_cache) > 16:
                self.num_cache.clear()
        full = RuleSet(rules)
        full.keeps = rules.keeps
        full.keep_specs = rules.keep_specs
        if cfg.get("propagate", True) and rules:
            minlen = int(cfg.get("propagate_min", 4))
            learned = {}
            # learn from the clean command text and the output only (the raw "prompt" holds
            # every intermediate keystroke redraw, which would teach us garbage fragments)
            for rec in sd.commands:
                for fld in ("cmd", "output"):
                    text = ANSI_RE.sub("", rec.get(fld, ""))
                    for s, e, label in find_matches(text, rules):
                        v = text[s:e]
                        if minlen <= len(v) <= 512 and "\n" not in v and v not in learned \
                                and len(learned) < 2000:
                            learned[v] = label

            def lit(v):
                x = re.escape(v)
                return (r"(?<!\w)" + x + r"(?!\w)") if (len(v) < 8 and re.fullmatch(r"\w+", v)) else x
            if learned:
                alt = "|".join(lit(v) for v in sorted(learned, key=len, reverse=True))
                full.append(Rule("learned", "SECRET", re.compile(alt), label_map=learned))
        with self.lock:
            self.num_cache[key] = (sd.version, full)
        return numbering, full


def verify_chain(path):
    prev, n = GENESIS, 0
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [l for l in f if l.strip()]
    except OSError as e:
        return {"ok": False, "records": 0, "error": str(e)}
    for i, line in enumerate(lines):
        n += 1
        try:
            rec = json.loads(line)
        except ValueError:
            if i == len(lines) - 1 and not line.endswith("\n"):
                return {"ok": True, "records": n - 1, "head": prev,
                        "warning": "the last record is incomplete (the recording was interrupted)"}
            return {"ok": False, "records": n, "error": "record %d is not valid JSON" % n}
        h = rec.pop("hash", None)
        if rec.get("prev") != prev:
            return {"ok": False, "records": n, "error": "chain broken at record %d" % n}
        if hashlib.sha256(canonical(rec)).hexdigest() != h:
            return {"ok": False, "records": n, "error": "record %d was modified" % n}
        prev = h
    return {"ok": True, "records": n, "head": prev}


# --------------------------------------------------------------------------
# liveness + recovery (same logic as `tlog recover`)
# --------------------------------------------------------------------------
def iso(ts):
    return dt.datetime.fromtimestamp(ts).astimezone().isoformat(timespec="milliseconds")


def lock_state(sdir):
    """'live' (tlog holds the lock) | 'free' (it died) | 'none' (old tlog, no lock file) | 'unknown'."""
    p = os.path.join(sdir, "session.lock")
    if not os.path.exists(p):
        return "none"
    try:
        fd = os.open(p, os.O_RDONLY)
    except OSError:
        return "unknown"
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return "live"
        except OSError:
            return "unknown"
        fcntl.flock(fd, fcntl.LOCK_UN)
        return "free"
    finally:
        os.close(fd)


def env_scan_alive(sdir):
    """Old sessions have no lock: look for a process whose environment carries TLOG_DIR=<sdir> (Linux)."""
    needles = {b"TLOG_DIR=" + d.encode() + b"\0" for d in {sdir, os.path.realpath(sdir)}}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return None
    for p in pids:
        try:
            with open("/proc/%s/environ" % p, "rb") as f:
                blob = f.read()
        except OSError:
            continue
        if any(n in blob for n in needles):
            return True
    return False


def session_status(sdir, ended):
    if ended:
        return "ended"
    ls = lock_state(sdir)
    if ls == "live":
        return "recording"
    if ls == "free":
        return "interrupted"
    if ls == "none":
        alive = env_scan_alive(sdir)
        return "unknown" if alive is None else ("recording" if alive else "interrupted")
    return "unknown"


def recover_session(sdir):
    """Close a session whose recorder died. Appends (never rewrites) hash-chained records."""
    path = os.path.join(sdir, "session.jsonl")
    lfd = os.open(os.path.join(sdir, "session.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(lfd)
        raise RuntimeError("tlog is still recording this session; stop it first")
    try:
        with open(path, "rb") as f:
            data = f.read()
        recs, pos = [], 0
        for raw in data.splitlines(keepends=True):
            try:
                recs.append(json.loads(raw.decode("utf-8")))
            except ValueError:
                break
            pos += len(raw)
        if not recs or recs[0].get("type") != "session":
            raise RuntimeError("session.jsonl has no valid header; cannot recover")
        if any(r.get("type") == "session_end" for r in recs):
            raise RuntimeError("this session has already ended")
        torn = data[pos:]
        if torn:                                         # half-written last record (power cut)
            with open(path + ".corrupt-tail", "ab") as f:
                f.write(torn)
            with open(path, "r+b") as f:
                f.truncate(pos)
        prev = recs[-1].get("hash", GENESIS)
        ncmd = sum(1 for r in recs if r.get("type") == "command")
        nid = max([r.get("id", 0) for r in recs if r.get("type") == "command"] or [0]) + 1
        mt = os.path.getmtime(path)
        out_recs = []
        meta_p, out_p = os.path.join(sdir, "inflight.json"), os.path.join(sdir, "inflight.out")
        recovered_cmd = False
        if os.path.exists(meta_p):
            try:
                with open(meta_p, encoding="utf-8") as f:
                    meta = json.load(f)
                try:
                    with open(out_p, "rb") as f:
                        out = f.read()
                    mt = max(mt, os.path.getmtime(out_p))
                except OSError:
                    out = b""
                cap = int(float(recs[0].get("options", {}).get("max_output_mb", 4)) * 1048576)
                end_t = max(mt, meta["start"])
                out_recs.append({
                    "type": "command", "id": nid, "cmd": meta["cmd"], "cwd": meta["cwd"],
                    "start": iso(meta["start"]), "end": iso(end_t),
                    "start_epoch": round(meta["start"], 3),
                    "duration_s": round(end_t - meta["start"], 3), "exit": None,
                    "prompt": meta["prompt"], "output": out.decode("utf-8", "replace"),
                    "interactive": False, "truncated": len(out) >= cap,
                    "output_bytes": len(out), "cols": meta.get("cols"), "rows": meta.get("rows"),
                    "incomplete": True})
                ncmd += 1
                recovered_cmd = True
            except (ValueError, KeyError, OSError):
                pass
        out_recs.append({"type": "session_end", "end": iso(mt), "exit": None, "commands": ncmd,
                         "reason": "recovered", "recovered_at": iso(time.time())})
        with open(path, "ab") as f:
            if pos and not data[:pos].endswith(b"\n"):
                f.write(b"\n")
            for r in out_recs:
                r["prev"] = prev
                r["hash"] = hashlib.sha256(canonical(r)).hexdigest()
                prev = r["hash"]
                f.write((json.dumps(r, ensure_ascii=False) + "\n").encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        for p in (meta_p, out_p):
            try:
                os.remove(p)
            except OSError:
                pass
        return {"recovered_command": recovered_cmd, "truncated_tail_bytes": len(torn),
                "records": len(recs) + len(out_recs)}
    finally:
        os.close(lfd)


def lock_info(sdir):
    try:
        with open(os.path.join(sdir, "session.lock")) as f:
            return json.loads(f.readline() or "{}")
    except (OSError, ValueError):
        return {}


def stop_session(store, sid):
    """Stop button: close an interrupted session, or ask a live tlog to finish (like closing its terminal)."""
    sdir = store.dir_for(sid)
    sd = store.get(sid)
    status = session_status(sdir, sd.end is not None)
    if status == "ended":
        raise HttpError(409, "this session has already ended")
    if status == "interrupted":
        try:
            res = recover_session(sdir)
        except RuntimeError as e:
            raise HttpError(409, str(e))
        return dict(res, ok=True, action="recovered")
    if status == "recording":
        info = lock_info(sdir)
        pid = info.get("pid")
        if not isinstance(pid, int) or info.get("host") != socket.gethostname():
            raise HttpError(409, "cannot identify the recorder process for this session; "
                                 "close the terminal that is recording it")
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                if b"tlog" not in f.read():
                    raise HttpError(409, "pid %d is not a tlog process any more; refresh and retry" % pid)
        except OSError:
            pass                                    # no /proc (macOS): rely on the lock
        try:
            os.kill(pid, signal.SIGHUP)             # same as the terminal window closing
        except PermissionError:
            raise HttpError(403, "not allowed to signal tlog (pid %d); it runs as another user" % pid)
        except ProcessLookupError:
            raise HttpError(409, "tlog (pid %d) has just exited; refresh" % pid)
        for _ in range(80):
            time.sleep(0.1)
            if store.get(sid).end is not None:
                return {"ok": True, "action": "stopped", "pid": pid}
        raise HttpError(504, "told tlog (pid %d) to stop but it is still closing; refresh in a moment" % pid)
    raise HttpError(409, "cannot tell whether this session is still running (it was recorded by an "
                         "older tlog and this system has no /proc). Close its terminal, then retry.")


# --------------------------------------------------------------------------
# HTTP layer
# --------------------------------------------------------------------------
MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
        ".txt": "text/plain; charset=utf-8", ".map": "application/json"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "tlog-web"
    sys_version = ""

    # injected by main()
    auth = None
    mode = "token"            # "token" (private link, default) or "password"
    launch_token = ""
    throttle = None
    web = None
    store = None
    verbose = False

    def log_message(self, *a):
        pass

    def log_request(self, code="-", size="-"):
        if Handler.verbose:
            sys.stderr.write("%s %s -> %s\n" % (self.command, urllib.parse.urlsplit(self.path).path, code))

    # -- response helpers ---------------------------------------------------
    def _send(self, status, body, ctype, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, obj, status=200, extra=None):
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8", extra)

    def body_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise HttpError(400, "bad content-length")
        if n > 2_000_000:
            raise HttpError(413, "body too large")
        raw = self.rfile.read(n) if n else b"{}"
        try:
            d = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            raise HttpError(400, "invalid JSON")
        if not isinstance(d, dict):
            raise HttpError(400, "JSON object expected")
        return d

    # -- security checks ----------------------------------------------------
    def allowed_hosts(self):
        port = self.server.server_address[1]
        return {"127.0.0.1:%d" % port, "localhost:%d" % port, "[::1]:%d" % port}

    def dispatch(self):
        try:
            if self.client_address[0] not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                raise HttpError(403, "loopback only")
            if self.headers.get("Host", "") not in self.allowed_hosts():
                raise HttpError(403, "bad Host header")
            u = urllib.parse.urlsplit(self.path)
            path = urllib.parse.unquote(u.path)
            query = urllib.parse.parse_qs(u.query)
            if self.command != "GET":
                origin = self.headers.get("Origin")
                site = self.headers.get("Sec-Fetch-Site")
                if origin is not None:
                    if origin not in {"http://" + h for h in self.allowed_hosts()}:
                        raise HttpError(403, "bad Origin")
                elif site is not None and site not in ("same-origin", "none"):
                    raise HttpError(403, "cross-site request refused")
                # (no Origin and no Sec-Fetch-Site = not a browser, so not CSRF-able; it still
                #  needs the session cookie + X-CSRF-Token for everything except login)
                ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
                if ctype != "application/json":
                    raise HttpError(415, "application/json required")
            if Handler.mode == "token" and self.command == "GET" and path in ("/", "/index.html") \
                    and "token" in query:
                return self.token_login(query["token"][0])
            if path.startswith("/api/"):
                self.api(path, query)
            elif self.command == "GET":
                self.static(path)
            else:
                raise HttpError(405, "method not allowed")
        except HttpError as e:
            self.send_json({"error": e.msg}, e.status)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:                                  # noqa
            if Handler.verbose:
                import traceback
                traceback.print_exc()
            try:
                self.send_json({"error": "internal error"}, 500)
            except Exception:                                   # noqa
                pass

    do_GET = do_POST = do_PUT = do_DELETE = dispatch

    def token_login(self, given):
        """Exchange the launch token (from the link printed in the terminal) for a session cookie."""
        wait = self.throttle.wait_time()
        if wait > 0:
            raise HttpError(429, "too many attempts; try again in %d s" % (wait + 1))
        if hmac.compare_digest(given.encode("utf-8", "replace"), Handler.launch_token.encode()):
            self.throttle.ok()
            tok, _csrf = self.web.create("local")
            # redirect so the token never stays in the address bar / history
            return self._send(302, b"", "text/plain",
                              [("Location", "/"), self.cookie_hdr(tok, SESSION_MAX)])
        self.throttle.fail()
        time.sleep(0.5)
        return self.static("/")                       # page explains: use the link from the terminal

    # -- static -------------------------------------------------------------
    def static(self, path):
        if path in ("/", "/index.html"):
            rel = "index.html"
        elif path.startswith("/static/"):
            rel = path[len("/static/"):]
        else:
            raise HttpError(404, "not found")
        full = os.path.realpath(os.path.join(STATIC_DIR, rel))
        if not full.startswith(os.path.realpath(STATIC_DIR) + os.sep) or not os.path.isfile(full):
            raise HttpError(404, "not found")
        with open(full, "rb") as f:
            body = f.read()
        self._send(200, body, MIME.get(os.path.splitext(full)[1], "application/octet-stream"))

    # -- auth ---------------------------------------------------------------
    def current(self):
        c = http.cookies.SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return None, None
        m = c.get(COOKIE)
        tok = m.value if m else None
        return tok, self.web.get(tok)

    def require(self):
        tok, s = self.current()
        if not s:
            raise HttpError(401, "login required")
        if self.command != "GET" and not hmac.compare_digest(
                self.headers.get("X-CSRF-Token", ""), s["csrf"]):
            raise HttpError(403, "bad CSRF token")
        return tok, s

    def cookie_hdr(self, tok, max_age):
        return ("Set-Cookie", "%s=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d" % (COOKIE, tok, max_age))

    # -- API ----------------------------------------------------------------
    def api(self, path, q):
        a = Handler.auth
        if path == "/api/mode" and self.command == "GET":
            return self.send_json({"mode": Handler.mode})
        if Handler.mode == "token" and path in ("/api/login", "/api/password"):
            raise HttpError(404, "not available: this server uses a private link, not passwords")
        if path == "/api/login" and self.command == "POST":
            d = self.body_json()
            wait = self.throttle.wait_time()
            if wait > 0:
                raise HttpError(429, "too many failed attempts; try again in %d s" % (wait + 1))
            user, pw = str(d.get("username", "")), str(d.get("password", ""))
            if a.check(user, pw):
                self.throttle.ok()
                tok, csrf = self.web.create(a.username)
                return self.send_json({"ok": True, "user": a.username, "must_change": a.must_change,
                                       "csrf": csrf}, extra=[self.cookie_hdr(tok, SESSION_MAX)])
            self.throttle.fail()
            time.sleep(0.5)
            raise HttpError(401, "invalid username or password")

        if path == "/api/me" and self.command == "GET":
            tok, s = self.current()
            if not s:
                raise HttpError(401, "login required")
            return self.send_json({"user": s["user"], "must_change": bool(a and a.must_change),
                                   "csrf": s["csrf"]})

        tok, s = self.require()

        if path == "/api/logout" and self.command == "POST":
            self.web.destroy(tok)
            return self.send_json({"ok": True}, extra=[self.cookie_hdr("", 0)])

        if path == "/api/password" and self.command == "POST":
            d = self.body_json()
            cur, new = str(d.get("current", "")), str(d.get("new_password", ""))
            new_user = str(d.get("new_username") or a.username).strip()
            wait = self.throttle.wait_time()
            if wait > 0:
                raise HttpError(429, "locked; try again in %d s" % (wait + 1))
            if not a.check(a.username, cur):
                self.throttle.fail()
                raise HttpError(403, "current password is incorrect")
            if len(new) < 8:
                raise HttpError(400, "new password must be at least 8 characters")
            if new in ("hacker", cur):
                raise HttpError(400, "choose a password different from the current/default one")
            if not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", new_user):
                raise HttpError(400, "username: 1-64 chars of letters, digits . _ @ -")
            a.set_credentials(new_user, new, False)
            self.throttle.ok()
            self.web.destroy_all_except(tok)
            self.web.s[tok]["user"] = new_user
            return self.send_json({"ok": True, "user": new_user})

        if path == "/api/builtins" and self.command == "GET":
            return self.send_json([{"id": b[0], "label": b[1], "description": b[2], "default": b[3]}
                                   for b in BUILTINS])

        if path == "/api/sessions" and self.command == "GET":
            return self.send_json(self.store.list())

        m = re.fullmatch(r"/api/sessions/([^/]+)/(info|commands|redactions|verify|check|screen|stop|instance)(?:/(\d+))?", path)
        if not m:
            raise HttpError(404, "not found")
        sid, what, num = m.group(1), m.group(2), m.group(3)
        sd = self.store.get(sid)

        if what == "verify" and self.command == "GET":
            return self.send_json(verify_chain(sd.path))

        if what == "info" and self.command == "GET":
            return self.send_json({"id": sid, "header": sd.header, "end": sd.end,
                                   "commands": len(sd.commands),
                                   "status": session_status(self.store.dir_for(sid), sd.end is not None)})

        if what == "stop" and self.command == "POST":
            if not self.body_json().get("confirm"):
                raise HttpError(400, "confirmation required")
            return self.send_json(stop_session(self.store, sid))

        if what == "redactions":
            if self.command == "GET":
                cfg = self.store.load_cfg(sid)
                return self.send_json(cfg)
            if self.command == "PUT":
                cfg = validate_config(self.body_json())
                self.store.save_cfg(sid, cfg)
                return self.send_json(cfg)
            raise HttpError(405, "method not allowed")

        cfg = self.store.load_cfg(sid)
        rules = build_rules(cfg)

        if what == "check" and self.command == "POST":
            text = str(self.body_json().get("text", ""))
            counts = {}
            _n, full = self.store.prepare(sid, sd, cfg, rules)
            chk = RuleSet(full)
            chk.keeps = loose_keeps(full.keep_specs)
            for _s, _e, label in find_matches(text, chk):
                counts[label] = counts.get(label, 0) + 1
            return self.send_json({"remaining": sum(counts.values()), "by_label": counts})

        if what == "instance" and self.command == "POST":
            d = self.body_json()
            text, action, spans = str(d.get("text", "")), d.get("action"), d.get("spans")
            if action not in ("redact", "keep", "unkeep") or not isinstance(spans, list) or len(spans) > 200 \
                    or len(text) > 3_000_000:
                raise HttpError(400, "bad request")
            label = re.sub(r"[^A-Za-z0-9-]+", "-", str(d.get("label") or "CUSTOM")).strip("-").upper()[:24] or "CUSTOM"
            for sp in spans:
                try:
                    s0, e0 = int(sp[0]), int(sp[1])
                except (TypeError, ValueError, IndexError):
                    raise HttpError(400, "bad span")
                if not (0 <= s0 < e0 <= len(text)):
                    raise HttpError(400, "span outside the screen text")
                value, anc = text[s0:e0], instance_anchors(text, s0, e0)

                def covers(r, typ, s0=s0, e0=e0):
                    return r["type"] == typ and any((m.start(1), m.end(1)) == (s0, e0)
                                                    for m in compile_custom(r).finditer(text))
                if action == "keep":
                    cfg["rules"] = [r for r in cfg["rules"] if not covers(r, "instance")]
                    if not any(covers(r, "keep") for r in cfg["rules"]):
                        cfg["rules"].append(dict(anc, type="keep", pattern=value, label="KEEP", enabled=True))
                elif action == "redact":
                    cfg["rules"] = [r for r in cfg["rules"] if not covers(r, "keep")]
                    if not any(covers(r, "instance") for r in cfg["rules"]):
                        cfg["rules"].append(dict(anc, type="instance", pattern=value, label=label, enabled=True))
                else:                                          # unkeep: redact this instance again
                    cfg["rules"] = [r for r in cfg["rules"] if not covers(r, "keep")]
            cfg = validate_config(cfg)
            self.store.save_cfg(sid, cfg)
            return self.send_json(cfg)

        if what == "screen" and self.command == "POST":
            d = self.body_json()
            text = str(d.get("text", ""))
            if len(text) > 3_000_000:
                raise HttpError(413, "screen too large")
            mode = d.get("mode") if d.get("mode") in ("token", "block") else cfg["mode"]
            numbering, full = self.store.prepare(sid, sd, cfg, rules)
            use = full if (d.get("redact", True) and rules) else []
            mrx = marker_regex(sd.header) if d.get("strip_marker") else None
            return self.send_json(screen_edits(text, use, numbering, mode, mrx))

        if what == "commands" and self.command == "GET":
            use_red = (q.get("redacted", ["1"])[0] != "0")
            numbering, rules = (self.store.prepare(sid, sd, cfg, rules) if (use_red and rules)
                                else (None, rules))
            if num is not None:
                rec = sd.by_id.get(int(num))
                if not rec:
                    raise HttpError(404, "no such command")
                out = dict(rec)
                if numbering:
                    mode = q.get("mode", [cfg["mode"]])[0]
                    mode = mode if mode in ("token", "block") else cfg["mode"]
                    for fld in ("cmd", "prompt", "output"):
                        out[fld] = redact(rec.get(fld, ""), rules, numbering, mode)
                out["redacted"] = bool(numbering)
                return self.send_json(out)
            return self.send_json(self.list_commands(sd, q, rules, numbering, cfg))

        raise HttpError(405, "method not allowed")

    def list_commands(self, sd, q, rules, numbering, cfg):
        text = (q.get("q", [""])[0]).strip()
        is_rx = q.get("regex", ["0"])[0] == "1"
        exit_f = q.get("exit", [""])[0]
        offset = max(0, int(q.get("offset", ["0"])[0] or 0))
        limit = min(200, max(1, int(q.get("limit", ["100"])[0] or 100)))
        rx = None
        if text:
            try:
                rx = re.compile(text if is_rx else re.escape(text), re.I)
            except re.error as e:
                raise HttpError(400, "invalid regex: %s" % e)
        matched = []
        for rec in sd.commands:
            code = rec.get("exit")
            if exit_f == "zero" and code != 0:
                continue
            if exit_f == "nonzero" and code in (0, None):
                continue
            if exit_f.isdigit() and code != int(exit_f):
                continue
            in_cmd = in_out = False
            if rx:
                in_cmd = bool(rx.search(rec.get("cmd", "")))
                in_out = (not in_cmd) and bool(rx.search(sd.plain_output(rec)))
                if not (in_cmd or in_out):
                    continue
            matched.append((rec, in_out))
        page = matched[offset:offset + limit]
        items = []
        for rec, in_out in page:
            cmd = rec.get("cmd", "")
            if numbering:
                cmd = redact(cmd, rules, numbering, "token")
            snippet = ""
            if rx and in_out:
                body = sd.plain_output(rec)
                if numbering:
                    body = redact(body, rules, numbering, cfg["mode"])
                snippet = "(match hidden by redaction)"
                for line in body.split("\n"):
                    if rx.search(line):
                        snippet = line.strip()[:200]
                        break
            items.append({"id": rec["id"], "cmd": cmd, "cwd": rec.get("cwd"),
                          "start": rec.get("start"), "exit": rec.get("exit"),
                          "duration_s": rec.get("duration_s"), "output_bytes": rec.get("output_bytes"),
                          "interactive": rec.get("interactive"), "truncated": rec.get("truncated"),
                          "snippet": snippet})
        return {"total": len(sd.commands), "matched": len(matched), "offset": offset, "items": items}


# --------------------------------------------------------------------------
def main():
    p = argparse.ArgumentParser(prog="tlog-web", description="Local-only web viewer for tlog sessions "
                                "(binds to 127.0.0.1; no remote access option exists).")
    p.add_argument("-p", "--port", type=int, default=int(os.environ.get("TLOG_WEB_PORT", DEFAULT_PORT)))
    p.add_argument("-d", "--dir", default=DEFAULT_DIR, help="tlog sessions directory")
    p.add_argument("--open", action="store_true", help="open the browser")
    p.add_argument("--password-login", action="store_true",
                   help="use a username/password login (default hacker/hacker, forced change) instead of "
                        "the private launch link")
    p.add_argument("--reset-auth", action="store_true",
                   help="with --password-login: reset the login to hacker/hacker and exit")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version="tlog-web " + __version__)
    a = p.parse_args()

    if not os.path.isfile(os.path.join(STATIC_DIR, "index.html")):
        print("tlog-web: the 'static' folder is missing next to tlog_web.py\n"
              "  expected: %s\n"
              "  Keep tlog_web.py together with its static/ folder (download tlog-suite.zip)."
              % os.path.join(STATIC_DIR, "index.html"), file=sys.stderr)
        return 1
    os.umask(0o077)
    auth = AuthStore(AUTH_PATH) if (a.password_login or a.reset_auth) else None
    if a.reset_auth:
        auth.reset()
        print("Login reset to hacker / hacker (you will be asked to change it).")
        return 0
    base = os.path.realpath(os.path.expanduser(a.dir))
    if not os.path.isdir(base):
        print("note: %s does not exist yet (record a session with `tlog start`)" % base, file=sys.stderr)

    Handler.auth, Handler.throttle, Handler.web = auth, Throttle(), WebSessions()
    Handler.mode = "password" if a.password_login else "token"
    Handler.launch_token = secrets.token_urlsafe(24)
    Handler.store, Handler.verbose = Store(base), a.verbose
    try:
        srv = Server((BIND_ADDR, a.port), Handler)
    except OSError as e:
        print("tlog-web: cannot bind %s:%d: %s (try --port)" % (BIND_ADDR, a.port, e), file=sys.stderr)
        return 1
    url = "http://%s:%d/" % (BIND_ADDR, srv.server_address[1])
    print("tlog-web %s  (local only)" % __version__)
    print("  sessions : %s" % base)
    if Handler.mode == "token":
        url = url + "?token=" + Handler.launch_token
        print("  open this private link (new every launch):")
        print("    %s" % url)
    else:
        print("  open     : %s" % url)
        if auth.must_change:
            print("  login    : hacker / hacker   <- default credentials; you will be asked to change them")
    if a.open:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")
    return 0


if __name__ == "__main__":
    sys.exit(main())
