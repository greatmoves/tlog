# tlog

Terminal session recorder for pentest evidence. Runs your shell in a PTY, adds a
`[LOG]` marker to the prompt, and records each command (text, cwd, start/end,
exit code, prompt rendering, output) to an append-only, hash-chained JSONL file.

Bash and zsh. Python 3.8+, standard library only.

## Install

    sudo install -m 755 tlog /usr/local/bin/tlog

## Use

    tlog start -n acme-internal -t client=acme      # start recording
    tlog start --prompt-time --exec-stamp           # time in marker + stamp line per command
    tlog start --marker '[REC {time}]' --color green --time-format '%H:%M:%S'

Inside a session:

    tlog pause | resume | status    # paused commands are NOT logged; pause/resume events are
    exit                            # stop recording

Afterwards:

    tlog list
    tlog show latest                          # command list
    tlog show latest -i 4 --plain             # one command + output
    tlog show latest -g 'nmap|10\.0\.0\.'     # regex over commands and output
    tlog verify latest                        # check hash chain
    tlog export latest -f md -o notes.md      # txt | md | jsonl

Sessions live in `~/tlog-sessions/<timestamp>_<name>/session.jsonl` (dir 0700, file 0600).

## Options (also settable in ~/.config/tlog/config.json)

    {"marker": "[LOG]", "color": "red", "prompt_time": false, "exec_stamp": true,
     "time_format": "%Y-%m-%d %H:%M:%S", "dir": "~/tlog-sessions", "max_output_mb": 4}

## JSONL format

One object per line. `session` header, then `command` / `event` records, then
`session_end`. Command records contain: `id, cmd, cwd, start, end, start_epoch,
duration_s, exit, prompt, output, interactive, truncated, output_bytes`.
`prompt` + `output` hold the raw bytes (ANSI included) the terminal displayed, so
they can be replayed through a terminal emulator for screenshots.
Every record has `prev` and `hash` (sha256 chain).

## If a session is stuck in "(recording)"

tlog writes an end record when the shell exits. If it can't (terminal closed, ssh dropped, `kill -9`, OOM, power loss),
the session is left open. tlog now handles each case:

| What happened | Result |
|---|---|
| Terminal window closed / ssh dropped / `kill` or `kill -HUP` on tlog | tlog hangs up the shell like a terminal would, saves the end record (`reason: hangup`) and exits. No orphan shell or `nmap` left running. A command that was mid-run is saved, marked **incomplete**, with the output so far. |
| `kill -9`, OOM killer, crash, power loss | Nothing can run at that moment, so the session shows **(INTERRUPTED)**. Run `tlog recover <session>` (or the web app's button). The command that was running is rebuilt from an on-disk journal as an incomplete command, and a half-written last record is trimmed (kept in `session.jsonl.corrupt-tail`). |
| tlog hits an internal error | Session is closed with `reason: error` and the shell is hung up. |

How it tells "recording" from "interrupted": tlog holds a kernel lock on `session.lock`, which the OS releases the moment the
process dies for any reason. `tlog list` shows `(recording)` / `(INTERRUPTED)`; `tlog recover` refuses to touch a live session.
Sessions recorded by older versions have no lock; on Linux they are detected by looking for a shell carrying `TLOG_DIR`.

    tlog list                 # shows (recording) / (INTERRUPTED)
    tlog recover latest       # close an interrupted session (appends records, never rewrites)

## Behaviour notes

- Full-screen programs (vim, less, htop) are flagged `interactive` and their output is not stored.
- Output per command is capped (head + tail kept, truncation marked inline).
- Input that the terminal doesn't echo (sudo/ssh passwords) is not captured.
- Inside the session `HISTCONTROL`/`HISTIGNORE` are cleared (bash) so the full command line is reliable.
- Programs that start their own shell/REPL (msfconsole, ssh, nested shells) are one record.
- The hash chain is tamper-*evident*, not tamper-proof: someone who rewrites the whole
  file and recomputes every hash can't be detected. Keep the head hash from `tlog verify`
  somewhere external if you need stronger guarantees.
- Fish and other shells are not supported yet.

## Web viewer

See [`tlog-web/`](../tlog-web/README.md) for a local-only web UI (search, redaction, terminal-style PNG screenshots).
