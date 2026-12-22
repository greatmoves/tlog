# tlog-web

Local-only web viewer for [tlog](../docs/CLI.md) sessions: search commands and output,
redact secrets, and export terminal-style PNG screenshots.

    python3 tlog_web.py            # then open http://127.0.0.1:8731/
    python3 tlog_web.py --open     # also opens your browser
    python3 tlog_web.py -d ~/tlog-sessions -p 9000

Python 3.8+, standard library only. No internet needed: xterm.js is vendored in `static/vendor`.

## Local only
- Binds to **127.0.0.1** and nothing else. There is intentionally no `--host` option.
- Rejects requests whose Host header isn't 127.0.0.1/localhost on its own port (DNS-rebinding defence)
  and any cross-site request. No outbound network requests are ever made; CSP blocks them in the page too.
- Other *users on the same machine* can still reach 127.0.0.1, which is what the login is for.

## Access
By default the server prints a **private link** when it starts, e.g. `http://127.0.0.1:8731/?token=...`.
Opening it signs your browser in (the token is swapped for a cookie and removed from the address bar). The token is random,
new on every launch, never written to disk, and there is no password and nothing to reset. Anyone who doesn't have the link
(for example another user on the same machine reaching `127.0.0.1`) just sees a page telling them to use it.
- Wrong tokens are throttled (lockout after 5 attempts, escalating).
- Sessions: HttpOnly + SameSite=Strict cookie, CSRF token on every write, 4 h idle / 12 h max. Closing the terminal running
  the server invalidates everything.
- Treat the link like a password: don't paste it into chats or screenshots.

**Prefer a password?** Start with `--password-login`: first run creates `hacker` / `hacker` (stored as a PBKDF2-SHA256 hash,
600k iterations, in `~/.config/tlog/web_auth.json`, mode 0600) and you're prompted to change it immediately.
`--reset-auth` resets that login to the default. Note a local user who can run commands as *you* can reset it, but then they
can read your session files directly anyway; the login only exists to stop *other* local users.

## Redaction
Your original `session.jsonl` is never modified. Rules live in `<session>/redactions.json`.
- **Auto-detect** (toggle each): password flags (`--password`, `-pSECRET`, hydra/netexec `-p`), `user:pass@` URLs,
  `curl -u`, impacket targets, Authorization/Cookie headers, AWS keys, PEM private keys, NTLM / Net-NTLM / Kerberos / crypt hashes,
  JWTs, API tokens, `password=`-style assignments. Off by default: IPv4, email, bare 32-hex.
- **Your rules**: plain text or regex (regex with a capture group redacts only group 1). Use "Redact selection" to select
  text in the terminal preview, click, done. Python regex syntax.
- **Propagation** (on by default): once any rule detects a secret, every other occurrence of that exact value
  (default >= 4 chars, adjustable with "min length") in the session is redacted too, whole-word for short values, and the same secret always gets the same token (`<REDACTED-PASSWORD-1>`), stable across views and restarts
  (stored as keyed hashes in `redactions.numbers.json`, never plaintext). Note: `-u test -p test` redacts both, since they are the same string.
- **Redaction is applied to the finished screen**, not the raw byte stream: the terminal first draws the command exactly
  as you saw it (backspaces, cursor edits, zsh/bash line redraws), then matches are found in that final text and the screen
  is redrawn. Secrets split by colour codes or wrapped across lines are caught, and nothing gets overwritten.
  If the redaction request fails, nothing is shown (fails closed).
- **Repeated values (username = password and similar):** when the same value appears more than once on a screen, the
  "Repeated values" panel lists every instance with a little context (`...-u [***] -p ***`). Tick or untick each instance on its own,
  or use the group checkbox to redact / keep all of them. Unticking the `-u test` instance while leaving `-p test` ticked redacts
  only the password. Choices are saved as "keep" rules and also apply when the same command line shows up again.
- **Select text, then choose:** *Redact all matches* hides every occurrence of the selected text everywhere in the session;
  *Redact this one only* hides just the occurrence you selected (it is identified by the text around it).
- The on-screen self-check understands instances you chose to keep and won't warn about them.
- Token mode (`<REDACTED-n>`) or block mode (same-width blocks; keeps column alignment).
- A **check** runs on what is actually on screen and warns if any known pattern is still visible.
- Search runs on the original text but results are always shown redacted.

## Hiding the [LOG] marker
Tick **hide [LOG] marker** in the toolbar to remove tlog's prompt marker (including the time, and `[PAUSED]`) from the preview and
PNG exports. Works for bash and zsh, including multi-line prompts, and is remembered in your browser.

## Sessions stuck in "(recording)"
The session list shows **(recording)** only while tlog is really running (it holds a kernel lock), **(INTERRUPTED)** when
the recorder died without closing the session, and nothing once it has ended. For anything not ended a button appears:
- **Close interrupted session** - appends a closing record to the hash chain. A command that was running when tlog died is saved
  as an *incomplete* command with its partial output; a half-written last record is trimmed (kept as `session.jsonl.corrupt-tail`).
- **Stop recording** (session still live) - sends tlog the same hangup a closing terminal window would, after a confirmation.
  That ends the shell in that terminal.
Both buttons ask for confirmation. This is the only time the web app writes to a session file, and it only appends.
Sessions from older tlog versions can't be checked for liveness on systems without `/proc` (shown as "no end marker").

## Screenshots
Preview = what you export. Themes (Kali / Ubuntu / macOS dark+light / Solarized), window frames (macOS / GNOME / XFCE),
font size, columns, output line window, editable title, optional provenance footer
(`tlog | session | cmd #n | record <hash> | redacted view`). Download or copy as PNG.
Exporting while "show original" is on asks for confirmation.

## Limits
- Redaction is pattern-based. Always read the screenshot before handing it over; the check is a safety net, not a guarantee.
- Secrets that terminal control sequences draw in a different order than they appear in the raw stream can be missed
  by pattern matching; the on-screen check exists to catch those.
- Redaction is applied to the data shown; it does not alter the recorded log or its hash chain.
- Very long outputs are shown 1,200 lines at a time (use the "lines" window).
