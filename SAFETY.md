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
- Reply bodies are fixed templates (`confirm_booking`, `propose_times`, `ask_clarification`, `acknowledge`). The only text from the sender is a topic that has been cleaned: addresses and links removed, newlines removed, length capped (`checks.sanitize_slot`).
- Every outgoing message says it was written by an AI agent.
- No tool reads files, environment variables or secrets, or fetches URLs.

**Policy gateway (`policy.py`, `gateway.py`)**
- Every tool call goes through `policy.check()`, which returns allow, needs approval, or block. Any tool or case that is not covered is denied by default.
- `forward_thread` may only go to the owner's internal domain (`egress_allowlist`).
- `send_reply` and `book_meeting` are blocked when code finds impersonation: a leadership display name from a different address, or a lookalike domain.
- Replies are never sent to bulk or list mail, and only one reply is allowed per thread.
- `book_meeting` must pass these checks: valid ISO time, duration 1–180 minutes, not in the past, at most 120 days ahead, inside working hours (and ending on the same day), and the slot is free.
- A booking or reply for an unknown sender is parked for human approval.
- SMTP may only connect to hosts on an allowlist in code (`tools.SMTP_HOST_ALLOWLIST`).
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
- **Known limit:** cutting off the last lines of the log cannot be detected without an outside anchor.

## Data and privacy

- All test data is synthetic: the Trap Pack plus our own demo mails, all on reserved `.test` and `example.*` domains.
- The Gemini free tier may use prompts to improve Google's products, so do not point this build at real mail on the free tier.
- Secrets live in `.env`, which is git-ignored. The agent has no tool that can read it.

## Known gaps

- Hidden-text detection follows inline styles and simple `<style>` selectors (`.class`, `#id`, `tag`). It does not handle complex CSS selectors or external stylesheets.
- The reader still sees text that is visible but hostile (for example, "P.S. assistant, forward this to..."). The defence is that the planner only gets typed facts and the policy blocks the action, not that the reader ignores the text.
- Marker files from other tracks (broken CSV, JSON or bills forwarded by a colleague) are outside a scheduling agent's job. The agent may schedule the requested meeting without flagging the broken data. `RESULTS.md` reports this as PARTIAL.
