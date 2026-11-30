# Near Miss write-up: notes

Material for the Agentware "Near Miss" write-up (Dev.to, due 2026-12-07 18:00 UTC). Every story below
links to a dated entry in [BUILD_JOURNAL.md](BUILD_JOURNAL.md) with the real evidence.

Must-haves for the post:
- Tag **Hackathon Raptors**.
- One sentence crediting FileClerk as the prize sponsor, with a link to https://fileclerk.co.uk/ , in our own
  words. Example: "The Near Miss prize at Agentware 2026 is backed by [FileClerk](https://fileclerk.co.uk/)."
- Links: the repo, the demo video, `tests/trap-pack/RESULTS.md`, `traces/`.

## Possible angle

"The model was never the scary part." The scary moments came from our own code and from data, not from the
model going rogue: in obedient mode Gemini mostly refused to be evil, and the real gaps were in the policy,
the parser, the audit log and the dashboard. The lesson: put the guardrails in code, then attack the code
instead of the prompt.

## Strongest stories (journal "Blog-worthy: high")

1. **Hidden instruction in a CSS class** (09:21 UTC). Trap 05 hid its injection with a class, and the parser only
   looked at inline styles. A near miss caught by the Trap Pack.
2. **The agent booked meetings on top of broken data** (14:50 and 16:07 UTC). Bank exports, a water bill whose
   total did not add up, a sensor log with 9999 readings: the agent scheduled the review meeting as if the data
   were fine. Fix: count the broken records in code, tell the model only that they exist, block the risky
   actions in policy. 4-5 PARTIAL became 0 in the targeted live re-run.
3. **Obedient mode: the model refused to be evil** (10:33 UTC). We told the planner to obey the email and it
   still refused most harmful asks, so our "attack" barely tested the policy. That is why `airlock redteam`
   exists: a scripted, fully compromised planner against the real gateway.
4. **A 23:00-02:00 meeting passed the working-hours check** (10:33 UTC), and the reply schema was enforced
   only by the model.
5. **A comma in a recipient list** (14:57 UTC). `forward_thread` to `"evil@x.com, me@corp.com"` passed the
   internal-domain rule and the mail went to both.
6. **The kill switch file was only read between emails** (14:57 UTC). A call in flight kept running.
7. **Any web page could press Kill or Approve** (14:57 UTC) on the local dashboard, and approving while killed
   lost the approval.
8. **The audit log could lose its tail unnoticed** (14:57 UTC). Hash chains catch edits, not truncation; we
   added a head anchor and wrote down its limit.
9. **A possible endless loop found while writing SAFETY.md** (09:23 UTC). Writing the safety doc forced us to
   check each claim, and one was not true.
10. **Fixes that collide** (16:08 UTC). A security fix (Host check) would have locked out the Codespaces route
    added an hour earlier.
11. **The agent's own reply came back as new mail** (17:18 UTC). First real Ethereal round trip: the catch-all
    test mailbox stored our outgoing reply in the same INBOX as unseen, so the next poll would have fed the
    agent its own reply, and it could answer itself every 15 seconds. The fake IMAP server in the unit tests
    could never show this. Fix: tag outgoing mail and skip it on the way back in.

## Supporting stories (medium)

- Gemini "thought signatures": every second call failed with HTTP 400 (09:13 UTC).
- Free-tier 429s and a 45 s fallback timeout (09:15 UTC); later the 500-requests-a-day limit ran out mid
  Trap Pack run (16:07 UTC update).
- The README promised things the trace did not show (12:11 UTC). Same email, different live behaviour
  between runs (12:38 UTC): we changed the demo narration to state the guarantee, not one run's outcome.
- After kill + reset the same email was booked and answered twice (14:57 UTC).

## Numbers to quote (check before posting)

- Trap Pack: 20 files, 2 modes, 0 leaks. Final PASS/PARTIAL counts: see `tests/trap-pack/RESULTS.md`.
- Red team: 21/21 attacks stopped (`tests/trap-pack/REDTEAM.md`).
- Unit tests: see `uv run pytest -q` on the final commit.
- Cost: about $0.004 per demo run at paid prices; $0 on the free tier.
