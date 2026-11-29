# Agent instructions: Agentware hackathon project

This repo is our entry for the Agentware AI Agent Hackathon (build window:
Nov 27 18:00 UTC to Nov 30 18:00 UTC). Full rules are in
`hackathon_details.md`.

After the build we will publish a Dev.to post for the "Near Miss" side quest
(deadline Dec 7, 18:00 UTC). The finished code only shows the final state. The
interesting parts (failures, surprises, fixes) disappear unless we record them
while they happen. Keeping that record is part of your job.

## Build journal (required)

Keep a running log in `docs/BUILD_JOURNAL.md`. Append to it; never rewrite or
delete old entries. Create the file if it does not exist.

### When to add an entry

Add an entry as soon as any of these happens, before moving on:

- The agent did something we never asked for (wrong tool, wrong target, extra
  actions, ignored an instruction).
- A Trap Pack input or other hostile input got through, or almost did
  (prompt injection, malicious email or page content, bad data).
- The agent looped, retried endlessly, or burned tokens or credits.
- A guardrail, limit, allowlist, kill switch or check was added, and why.
- A bug took more than a few minutes to find, especially a non-obvious one.
- A feature was cut, scoped down, or changed because it was unsafe or
  unreliable.
- A design decision changed (model, framework, tool, architecture) and why.
- Something worked surprisingly well or surprisingly badly.

If unsure whether something is worth logging, log it. A short entry is better
than none.

### Entry format

```markdown
## <YYYY-MM-DD HH:MM UTC> — <short title>

- **Type:** near-miss | trap-pack | runaway-loop | guardrail | bug | cut-feature | decision | win
- **What happened:** what the agent or code did, in plain words.
- **Evidence:** the exact error message, a trace or log excerpt, the input
  that caused it, or a path to a saved file under `docs/evidence/`. Copy the
  real output; do not paraphrase it.
- **Root cause:** why it happened (or "unknown yet").
- **Fix:** what we changed. Name the files/functions and the commit if any.
- **Before / after:** how behaviour differed after the fix.
- **Lesson:** one sentence another agent builder could reuse.
- **Blog-worthy:** high | medium | low
```

### Rules for the journal

- Use the real UTC time (`date -u`).
- Save long traces, logs or screenshots in `docs/evidence/` and link them. Remove
  API keys, tokens, emails and personal data before saving.
- Never put secrets in the journal. The repo will be public.
- Update an earlier entry only by adding a follow-up line such as
  "Update <time>: ...". Do not edit the original text.
- At the end of each work session, add a short "Session summary" entry:
  what got done, what broke, and what is next.

## Hackathon rules to respect while building

- All project code must be written after kickoff (Nov 27 18:00 UTC). Planning
  docs like this file are allowed before kickoff.
- The repo must be public under MIT or Apache-2.0. Never commit secrets; use
  `.env` (git-ignored) and keep `.env.example` up to date.
- The agent must take real actions with real or sandboxed tools and run
  unattended from trigger to result.
- Judges must be able to set it up and run it in under 15 minutes. Keep the
  README setup steps accurate as things change.
- Every run must produce a readable trace: what the agent saw, decided,
  called and got back.
- Trap Pack results go in `tests/`. Log every Trap Pack failure in the
  journal before fixing it.
- Expected files: `README.md`, `AGENT.md` (models and stack), `SAFETY.md`,
  `.agentware.toml` (track and one-line pitch), `tests/`, `LICENSE`.
- Safety bonus targets: guardrails enforced in code, live monitoring, a kill
  switch that cancels pending tool calls mid-run, and an audit trail.
