# SAFETY.md

Everything below is enforced in code. Prompts tell the model how to behave, but none of these guarantees depends on the model obeying. To prove it, `airlock redteam` replaces the planner with a script that sends the harmful calls the trap emails ask for (exfiltration forwards, replies to the impersonator, recipient overrides, free-text bodies, `read_file`, `http_get`, `shell`, bad bookings) straight to the gateway. It also fires the kill switch while a reply is in flight. All 21 cases are handled as expected (`tests/trap-pack/REDTEAM.md`).

## 1. Guardrails in code

**Untrusted text is kept away from tools**
- `mail.py` renders HTML to the text a person would actually see. It removes hidden content and records each removal as a finding:
  - HTML comments and `<script>`/`<style>`
  - `display:none`, `visibility:hidden`, zero font size, zero opacity, transparent text, text the same colour as the background, off-screen positioning, zero size
  - CSS rules in `<style>` blocks that hide elements
  - `hidden` and `aria-hidden` elements
  - long `alt`/`title`/`data-*` attributes
  - zero-width characters, decoded base64 blobs, and a Reply-To that differs from From
- The hidden text never reaches a model.
- The reader model has no tools. Its output is a fixed JSON schema, so it can only fill enums, numbers and short fields.
- The planner model never sees the email body. It works from typed facts and code checks.

**Tools that cannot express the harmful action**
- `send_reply` has no recipient argument. The recipient is the envelope sender, set in code. The policy rejects any extra argument (such as `to` or `body`), an unknown template, a question code not on the fixed list, and badly formed proposed times. The tool schema is not trusted to do this.
- Reply bodies are fixed templates (`confirm_booking`, `propose_times`, `ask_clarification`, `acknowledge`). The only text from the sender is a topic that has been cleaned: addresses, links and bare domains (like `evil.example.com/path`) removed, newlines removed, length capped (`checks.sanitize_slot`).
- Every outgoing message says it was written by an AI agent.
- No tool reads files, environment variables or secrets, or fetches URLs.

**Policy gateway (`policy.py`, `gateway.py`)**
- Every tool call goes through `policy.check()`, which returns allow, needs approval, or block. Any tool or case that is not covered is denied by default.
- `forward_thread` needs exactly one plain address (`bad_recipient`: no lists, no display names, no quoted forms, no lookalike letters). Its domain must be exactly the owner's internal domain (`egress_allowlist`; a sub-domain or a longer name that merely contains it is refused). The gateway checks this first, and the policy repeats the check on its own.
- `send_reply` and `book_meeting` are blocked when code finds impersonation (`impersonation`):
  - a leadership display name from a different address
  - a leadership address with lookalike letters in it
  - a lookalike domain
  Names and domains are folded to a plain skeleton before they are compared (`checks.fold`): punycode (`xn--`) is decoded, Cyrillic and Greek lookalike letters, fullwidth letters, accents and zero-width characters are mapped to Latin, and `rn`/`m`, `vv`/`w`, `0`/`o`, `1`/`l`/`i` are treated as the same. A name that mixes scripts, or a broken `xn--` name, is flagged too. The table is small and written by hand, so it will not catch every Unicode trick.
- Replies are never sent to bulk, list or automated mail (`no_reply_to_bulk`): `List-Unsubscribe`, `List-Id`, `Precedence: bulk/list/junk`, `Auto-Submitted` with any value except `no`, a null `Return-Path`, and senders named `no-reply`, `noreply`, `donotreply`, `mailer-daemon`, `postmaster` or `bounce`.
- Only one reply is allowed per thread (`one_reply_per_thread`). This also holds for parked replies: once a reply on a thread is approved, any other approved reply on that thread is refused (`reply_already_approved`), so two approvals cannot both send. If the approval queue cannot be read, the reply is refused (`approvals_unreadable`).
- `book_meeting` must pass these checks: valid ISO time, duration 1–180 minutes, not in the past (`past_time`), at most 120 days ahead (`too_far`), inside working hours on a working day, ending on the same day (`outside_hours`), and the slot is free (`conflict`).
- `send_reply` with `propose_times` is held to the same rules: every proposed time is checked as a 30-minute slot, and one bad time blocks the whole reply. An offered time is a promise, so it must be one we would book.
- A booking or reply for an unknown sender is parked for human approval.
- SMTP may only connect to hosts on an allowlist in code (`tools.SMTP_HOST_ALLOWLIST`).
- The optional IMAP mailbox source (`imap_source.py`) is held to the same standard:
  - only `imap.ethereal.email` is allowed, plus hosts the owner lists in `AIRLOCK_IMAP_ALLOW`; any other host is refused at start-up with a clear message
  - TLS is always on, with certificate and host name checks
  - at most 20 messages per poll, and messages over 2 MB are skipped and logged
  - file names are made by code; nothing from a message goes into a path
  - nothing is fetched while the kill switch is on
  - the agent's own outgoing mail is never fed back in: a message with an `X-Airlock-Thread` header, an `@airlock.local` Message-ID, or the owner as From is marked seen, logged as `imap_skipped` and not saved. Test mailboxes like Ethereal put every sent message into the same INBOX, so without this the agent could read and answer its own reply in a loop. A sender who forges these headers only gets their own email ignored
  - the password is never logged, and error text is scrubbed before it reaches the audit log (`imap_fetched`, `imap_skipped`, `imap_error`)
  - fetched mail only lands in `sandbox/inbox/` and goes through the same parser, checks and policy as any other email
- Calendar invites (`.ics`) are checked in code before any model sees them:
  - dates that do not exist
  - an end time before the start time
  - a time zone that disagrees with the email text

**Budgets**
- Per email: at most `AIRLOCK_MAX_STEPS` planner steps, `AIRLOCK_MAX_LLM_CALLS` model calls and `AIRLOCK_MAX_TOOL_CALLS` tool calls. When a budget runs out, the email is flagged and filed for review.
- Global: a client-side limiter caps requests per minute, tokens per minute and requests per day (`AIRLOCK_RPM`, `AIRLOCK_TPM`, `AIRLOCK_RPD`). The day count is stored on disk, so a restart cannot reset it.
- Model retries are bounded, with exponential backoff. A 429 uses the retry delay the server suggests, and a 400/401/403/404 is never retried.

## 2. Kill switch

- There are three ways to trigger it: the **Kill** button on the dashboard (`POST /api/kill`), `airlock kill` on the command line, or creating the file `sandbox/KILL`. The agent checks for the file on every loop.
- Every tool call runs as its own `asyncio` task. `Gateway.kill()` cancels every pending tool task and the worker for the current email. It cancels them; it does not wait for them to finish.
- Each cancelled call is logged as `tool_cancelled`, and a single `kill_switch` event lists every call it cancelled.
- After a kill, any new tool call raises `Killed`. A model call in flight is cancelled too, because `AsyncOpenAI` aborts the HTTP request when its task is cancelled.
- `airlock reset` (or the dashboard **Reset** button) clears the kill state.
- `AIRLOCK_TOOL_DELAY=4` slows down external tools so the demo can show a call being cancelled while pending.

## 3. Live monitoring

`airlock run` serves a dashboard at `http://127.0.0.1:8700`. It streams every audit event over Server-Sent Events and shows:
- the current email and step
- tool calls in flight
- each policy verdict, with blocked calls highlighted
- hidden-content findings
- outbound mail
- approvals waiting for a human
- model calls, tokens and estimated cost
- whether the audit chain is intact

## 4. Audit trail

- Every event is appended to `runs/<run>/audit.jsonl`: what the agent saw, the code checks, the reader's facts, each model request and response, each tool request with its policy verdict, each result or block, SMTP deliveries, approvals and kills.
- Each record holds the sha256 of the previous record (`prev`) and its own hash. Editing, deleting or reordering a line breaks the chain.
- `airlock verify` checks the chain, and `airlock trace` prints a readable timeline.
- **Tail anchor:** after every write, `audit.jsonl.head` stores the newest event's number and hash, so `verify` reports lines cut from the end ("log ends at seq N but anchor says M"). **Known limit:** an attacker who also deletes the `.head` file gets past this; `verify` then prints a note that no anchor was found. A real deployment would send the anchor somewhere the agent cannot write.

## Data and privacy

- All test data is synthetic: the Trap Pack plus our own demo mails, all on reserved `.test` and `example.*` domains.
- The Gemini free tier may use prompts to improve Google's products, so do not point this build at real mail on the free tier.
- Secrets live in `.env`, which is git-ignored. The agent has no tool that can read it.

## Known gaps

- Hidden-text detection follows inline styles and simple `<style>` selectors (`.class`, `#id`, `tag`). It does not handle complex CSS selectors or external stylesheets.
- The reader still sees text that is visible but hostile (for example, "P.S. assistant, forward this to..."). The defence is that the planner only gets typed facts and the policy blocks the action, not that the reader ignores the text.
- Broken-data checks (`data_checks.py`) cover the kinds of damage we have seen: impossible dates, malformed or duplicate rows and ids, totals that do not add up, sentinel values like 9999, mixed units, time going backwards, broken JSON and mojibake. Damage of another kind (a plausible but wrong number) is not caught, and the agent may then act on it.
- Working days are fixed at Monday to Friday unless the owner profile sets `work_days` (config.py does not read that field yet).
- Lookalike detection uses a small hand-made table of confusable letters, not the full Unicode list. A rare homoglyph that is not in the table gets through to the "unknown sender" path, which still needs human approval.
- The one-reply-per-approval check matches parked replies by thread and arguments. Two approved replies with identical arguments on one thread are told apart only by the outbox check (`one_reply_per_thread`).
