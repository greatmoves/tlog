<div align="center">

# 🔴 tlog

**Record your terminal. Search it. Redact it. Screenshot it.**

A terminal session recorder for pentesters, plus a local-only web viewer that turns command history into redacted, terminal-style evidence screenshots.

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Status](https://img.shields.io/badge/status-experimental-orange)

<img src="docs/img/web-ui.png" alt="tlog-web" width="860">

</div>

## What it does

- **`tlog`** records every command in your bash/zsh session (output, time, exit code, working directory) with a `[LOG]` marker in your prompt, into a tamper-evident log.
- **`tlog-web`** is a login-protected viewer that runs on `127.0.0.1` only. Search your history, auto-redact secrets, and export screenshots that look like a real terminal.

<img src="docs/img/evidence-gnome.png" alt="Example evidence screenshot" width="720">

## Quick start

```bash
git clone https://github.com/greatmoves/tlog.git && cd tlog

sudo install -m 755 tlog /usr/local/bin/tlog      # install the recorder
tlog start -n my-engagement                       # record; type `exit` to stop
python3 tlog-web/tlog_web.py --open               # review at http://127.0.0.1:8731/
```

`tlog-web` prints a private link (new on every launch) and `--open` opens it for you. There's no password to remember; other users on the machine can't get in without the link.
More options: [docs/CLI.md](docs/CLI.md) · [tlog-web/README.md](tlog-web/README.md)

## Good to know

- Recordings are stored **unencrypted** (file mode `0600`) and contain everything that appeared on your screen, including credentials.
- The viewer has no TLS. Keep it on localhost; never expose it to a network.
- Tested on Ubuntu 24.04 (bash 5.2, zsh 5.9) and headless Chromium. Not yet tested on Kali itself or macOS.

## License

[MIT](LICENSE). Bundled third-party code: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Disclaimer

This project was written in conjunction with AI and has not been independently reviewed or security-audited. It is provided **as is, with no warranty**, and the authors accept no responsibility or liability for its use.

Redaction is automatic pattern matching and **will miss things**. **Review every screenshot and report yourself before sharing it with a client or anyone else**, and don't rely on this tool alone to protect client data or meet your legal, contractual or privacy obligations. Only use it on systems you are authorised to test.
