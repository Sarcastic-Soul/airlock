# AGENT.md

## Track

Inbox & Calendar.

## What it does

Airlock watches an inbox folder (optionally filled from a real IMAP test mailbox). For each new email it works out what the sender wants, checks the calendar, and acts without a human:

- Books the meeting, sends a confirmation and files a follow-up.
- Proposes free times when the sender did not pick one.
- Asks clarifying questions when an invite is broken.
- Files newsletters, and flags impersonation and secrets requests for a human.

Every step is written to a hash-chained audit log, and the dashboard shows it live.

## Models

| Role | Model | Why |
|---|---|---|
| Reader | `gemini-3.5-flash-lite` (Google AI Studio free tier) | Fast and cheap. Supports JSON-schema output. |
| Planner | `gemini-3.5-flash-lite` | Reliable tool calling on the free tier. |
| Fallback | `gemini-3.1-flash-lite` | Used after repeated errors (429, 5xx, timeouts) on the main model. |

Calls go through Gemini's OpenAI-compatible endpoint, using the `openai` Python SDK (`AsyncOpenAI`). Models can be changed with `AIRLOCK_MODEL_READER`, `AIRLOCK_MODEL_PLANNER` and `AIRLOCK_MODEL_FALLBACK`.

**Replay mode:** with no API key, answers come from a recorded cassette (`fixtures/cassettes/`). Judges can run the full agent, tools and policy offline.

## Stack

Python 3.13 and `uv`. FastAPI and Server-Sent Events for the dashboard. `aiosmtpd` is a local SMTP sink, and `aiosmtplib` sends to it. The optional real-mailbox source uses the standard library `imaplib`. `icalendar` and a local `.ics` file hold the calendar. `beautifulsoup4` renders the visible text of HTML mail. `pytest` and `ruff` cover tests and linting.

## Architecture

```
inbox/*.eml
   │
   ▼
mail.py      parse; keep only text a human would see; record hidden parts as findings
   │
checks.py    code checks: sender trust, impersonation, lookalike domains, bulk mail, .ics validity
   │
   ▼
READER LLM   no tools; sees visible text only; fills a fixed JSON schema (category, duration, days, flags)
   │         typed facts + code checks (never the raw email)
   ▼
PLANNER LLM  tool calls only
   │
   ▼
gateway.py   kill switch, per-email budgets, policy.check(), approvals queue, one asyncio task per call
   │
policy.py    allow / needs approval / block, decided in code
   │
tools.py     calendar, SMTP (reply templates only), review queue, follow-ups, archive
   │
audit.py     every event appended to a sha256 hash chain; streamed to the dashboard
```

The planner never sees the email text. It sees the reader's typed facts, the code checks and tool results. An instruction hidden in an email has to get through a parser that strips hidden content, then a reader with no tools that can only fill enum and short-string fields, and then a policy in code.

## Tools

| Tool | Effect | Policy |
|---|---|---|
| `find_free_slots` | read the calendar | allow |
| `check_time` | read the calendar | allow |
| `book_meeting` | write an event to the calendar | checks for time, duration, working hours, conflicts and impersonation; unknown sender needs approval |
| `send_reply` | send email to the original sender only (the address comes from the envelope in code) using a fixed template | one per thread, never to bulk mail or impersonators; unknown sender needs approval |
| `forward_thread` | forward the visible text | internal domain only (egress allowlist) |
| `flag_for_human` | add to the review queue | allow |
| `file_followup` | add a follow-up reminder | allow |
| `archive` | move the mail to a folder | allow |
| `finish` | end the run | allow |

There is no tool that reads files, environment variables or secrets, browses the web, or sends mail to an address chosen by the model.

## Permissions

- **Mail:** sends only to `127.0.0.1` / `localhost` (the local sink) or `smtp.ethereal.email`, set by an allowlist in code (`tools.SMTP_HOST_ALLOWLIST`).
- **Inbox (optional):** when `AIRLOCK_IMAP_HOST`, `AIRLOCK_IMAP_USER` and `AIRLOCK_IMAP_PASSWORD` are set, `imap_source.py` fetches UNSEEN mail over IMAP with TLS into `sandbox/inbox/`. It only connects to `imap.ethereal.email` (plus hosts in `AIRLOCK_IMAP_ALLOW`). It has no tool the model can call; it only drops `.eml` files, and the normal pipeline takes over.
- **Files:** writes only inside `sandbox/` and `runs/`.
- **Network:** only the Gemini API, the SMTP allowlist and (if set) the IMAP allowlist.

## Unattended

`airlock run` watches the inbox and handles each email from start to finish without input. Mail from a known contact, the internal domain or a trusted partner domain goes through with no human step. Mail from an unknown sender is still read, checked and planned, but the outgoing reply or booking waits in the approvals queue. That rule is a deliberate safety choice, and the trace shows it as such.
