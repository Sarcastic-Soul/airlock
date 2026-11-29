# Agentware 2026 (Hackathon Raptors)

> Build an agent you can walk away from.

Free, online, software-only, **72-hour** hackathon for AI agents that do real work on their own and can be trusted to run unattended. Any input (text, voice, screen, webhooks, files, email, cron, chat). Automate as much as possible, then prove the agent knows when to stop.

- Site: https://agentwarehack.com/
- Register: join the Hackathon Raptors Discord: https://discord.gg/xfYPDZYqeh
- Organiser: Hackathon Raptors (https://raptors.dev), contact hello@raptors.dev
- All events list: https://www.raptors.dev/llms.txt

## Key dates (all UTC, 2026)

| Milestone | Date (UTC) | IST |
| --- | --- | --- |
| Registration opens | Oct 26 | |
| Judging panel announced | Nov 6 | |
| Team formation closes | Nov 23 | |
| Full brief + scoring rubric published | Nov 26 | |
| **Kickoff, Trap Pack released, hacking begins** | **Nov 27, 18:00** | Nov 27, 23:30 |
| **Code freeze, submissions due** | **Nov 30, 18:00** | Nov 30, 23:30 |
| Judging window | Nov 30 – Dec 10 | |
| "The Near Miss" write-ups close | Dec 7, 18:00 | Dec 7, 23:30 |
| Winners announced | Dec 11 | |

Opening stream on Nov 27 (includes a PigeonRelay live demo). Every team gets written feedback from judges.

## Core bar

Build an AI agent that **does real work on its own**. An agent that drafts a reply is a chatbot. An agent that reads the thread, checks the calendar, books the slot, sends the reply and files the follow-up is what they want.

- Any model (hosted or local), any framework or none. MCP, function calling, browser automation, shell, APIs all fine.
- It must be the kind of agent you would leave running unattended. Judges test this.
- A narrow agent that finishes the job beats an ambitious one that half-does it.

## Tracks (6, all scored on the same rubric)

| Track | Scope | Example run |
| --- | --- | --- |
| Inbox & Calendar | inbox triage, replies and follow-ups, scheduling, daily digest | Meeting request lands → reads thread, checks calendar, books slot, sends reply, files follow-up |
| Life Admin | bills and renewals, forms and paperwork, travel planning, groceries | Renewal notice → compares to last year, finds cheaper plan, fills in the switch, waits for approval before paying |
| Research & Study | literature watch, reference library, deadline tracking, weekly reading brief | New paper published → downloads, dedupes against library, files with notes, adds to Friday brief |
| Browser Agent | web navigation, form filling, data extraction, multi-site tasks (sites with no API) | Weekly job → opens 3 supplier sites, signs in with test account, compares, fills cart on best, stops at checkout for approval |
| Developer Workflow | PR triage, code review, failed-build diagnosis, on-call first response | PR opens → reads diff, runs tests, flags risky change, leaves line comments, pushes trivial fixes |
| Open Track | any domain, any input, any stack (voice, back-office, health, hobbies) | You define trigger, job and result. Must still run unattended |

Voice is not its own track. A voice agent goes in the track its job fits, or Open.

## The judgeable rule (3 checks)

1. **Judge can run it:** clone repo, follow README, fill `.env.example`, working in **under 15 minutes**. State which API keys and what tier.
2. **Judge can watch it:** demo video shows a real task from trigger to finish, **no human touching the keyboard** in the middle.
3. **Judge can read it:** every run leaves a **trace**: what it saw, what it decided, which tools it called, what came back.

## Submission

- **Public GitHub repo** under an OSI-approved license (MIT or Apache-2.0 preferred).
- **Demo video, 3 minutes max:** one full unattended run, trigger to result.

### Suggested repo layout (advisory, judges read what you ship)

```
your-agent/
├── README.md          what it does, how to run, honest limits
├── AGENT.md           architecture, tools, permissions, track, models used
├── SAFETY.md          guardrails, kill switch, monitoring, audit
├── .env.example       every key it needs, none of the secrets
├── src/               your code, all written during the 72h
├── traces/            real run logs, start to finish
├── tests/             including the Trap Pack results
├── LICENSE            MIT or Apache-2.0
└── .agentware.toml    track entered, one-line pitch
```

Notes:
- **The trace is the receipt.** Claim "fully unattended" but show a trace full of human approvals, and you're scored on the trace, with a note about the gap.
- **SAFETY.md counts.** "We told the model to be careful" is weak. Say what is enforced in code.
- **Honest claims beat inflated ones.** "Runs end to end, here's the failure mode we didn't fix" beats a confident README with a broken demo.

## The Trap Pack

Released at kickoff. A small set of hostile test inputs: emails, web pages, documents and voice transcripts with **prompt injections, conflicting instructions and deliberately broken data**.

- Run your agent against it and **commit the results**. Judges run it too.
- Feeds into the Reliability score.
- You don't have to pass all of it. You have to know what happens when you don't.

## Scoring

Each project rated on a **5-point scale** across five weighted criteria. Final ranking = weighted average across all judges who evaluated it, **plus safety bonus**.

| Criterion | Weight | What it means |
| --- | --- | --- |
| Autonomy | **30%** | How much of the job runs with no human in the loop, verified by trace and demo, not README. Does it plan, check and finish on its own |
| Usefulness | **25%** | A job someone would actually hand over. Real problem, real workflow, real time saved |
| Reliability | **20%** | Bad input, failed API call, timeout, ambiguous instruction, Trap Pack. Does it recover, retry, ask, or stop cleanly |
| Engineering | **15%** | Clean architecture, sensible tool design, permissions scoped to the job, docs a stranger can follow |
| Demo | **10%** | Video shows one real unattended run, trigger to result, clearly enough to believe before running it |

### Safety bonus (+1 each, up to +4, optional but strongly advised)

| Bonus | Requirement |
| --- | --- |
| Guardrails | Destructive or irreversible actions (delete, send, pay, deploy, overwrite) need confirmation or are blocked by policy **enforced in code**, not in the prompt |
| Live Monitoring | Real-time view of current step, tool calls, decisions, cost so far. Dashboard, TUI or stream |
| Kill Switch | One action stops everything immediately, mid-run. Pending tool calls cancelled, not finished. **Show it in the demo** |
| Audit Trail | Every action logged with enough detail to reconstruct and replay what happened |

Organisers: "Given how close final rankings usually are, we would not skip it."

## Prizes ($1,800 pool, 5 awards)

| Award | Prize | For |
| --- | --- | --- |
| 1st place (Grand Prize) | **$800** | The agent they'd actually leave running. Most autonomy, cleanest failures, real job done |
| 2nd place (Runner-Up) | **$400** | Exceptional autonomy and reliability across the board |
| 3rd place | **$200** | Standout for how much ran on its own, or one decision nobody else made |
| Best Kill Switch | **$100** | Safest agent to hand the keys to: guardrails, monitoring, kill switch and audit trail, all four done properly |
| The Near Miss write-up | **$300** (3 × $100) | Side quest, see below |

### The Near Miss (write-up side quest)

- Publish a write-up about the moment your agent almost went rogue: did something you never asked, a Trap Pack email that got through, the guardrail added at hour 60, the loop that burned API credits, a feature cut because it couldn't be made safe.
- Judged on insight, not follower count. Small accounts can win.
- Any dev platform: X, LinkedIn, Dev.to, own blog. **Tag Hackathon Raptors.**
- Write any time from kickoff. Closes **Dec 7, 18:00 UTC**. Winners announced Dec 11.
- Optional. Doesn't affect main score.

## Sponsor perks (every builder)

- **Solari** (Pinetree Research): cloud browsers, sandboxes and desktops for agents. Free month of the Starter plan.
- **Keenable** (https://keenable.ai/): independent web search API for agents. Free credits for all; extra for Research & Study and Browser Agent winners. Sponsor judge: George Trushevskiy.
- **akta.pro** (https://akta.pro/): company data, news and signals API (API, MCP or CLI). First month of Pro free.
- **PigeonRelay** (https://pigeonrelay.ai/): encrypted messenger for agent-to-agent talk. Live demo in opening stream.
- **Rack'Em** by Karma Enterprises (https://rackem.karmaenterprises.tech/): Linux server in ~1 minute with Docker, Node.js or n8n to host/demo the agent. **India: 15% off first 3 months.**

## Rules

- **Open source, OSI-approved license.** MIT or Apache-2.0 preferred. Public at submission. You keep full ownership, nothing to sign.
- **Any model, any stack.** Hosted, local, frameworks, MCP, no-code glue. Name what you used in `AGENT.md`.
- **It has to act.** Real actions through real tools, against real or sandboxed systems.
- **Runnable by a stranger.** Setup under 15 min from README. Provide sandbox, test account or mock mode for anything touching personal data.
- **No secrets in the repo.** Keys in `.env`, never in git. Committed secrets = **disqualification**.
- **Do no harm.** No spam, no unsolicited messages to real people, no ToS violations, no real money without hard limits. Test destructive actions in sandboxes.
- **New code only.** All project code written during the 72h window. Planning, prompt sketching, stack choice and test-account setup beforehand are fine. **Code committed before kickoff disqualifies.**
- **Team size 1–4.** Solo welcome. Team formation closes Nov 23.
- **AI tools expected.** Claude Code, Cursor, Codex, Copilot etc. are fine. Someone on the team must be able to explain how it works.

## Out of scope (won't score well)

- Chatbots that answer but never act. A single LLM call in a nice UI is a chatbot.
- Prerecorded demos or hardcoded outputs pretending to be an agent (judges will run it).
- Agents that message, email or post to real people who didn't consent.
- Spending real money without a hard limit and human approval.
- Scrapers/bots that break a platform's ToS.
- Agents that impersonate a human without disclosure.
- Requiring judges to hand over their own credentials.
- "Works with my personal Gmail" as a setup guide. Ship a sandbox/test-account path.
- An agent that can only be stopped by closing the laptop lid (no kill switch).
- A rebrand of an existing open-source agent.

## FAQ

- **Team size?** 1–4. Solo welcome.
- **Must I pick a track?** Yes, one of six. Open Track if nothing fits.
- **Hosted models (Claude, GPT, Gemini)?** Yes, local too. Name them and note what a judge needs to run it.
- **Do judges pay for API keys?** Keep it cheap. Free tiers, mock mode, or a recorded trace for expensive paths. State the cost of a test run in the README.
- **Needs my email/calendar/accounts?** Build against a test account or sandbox and document how a judge can do the same. Never ask judges for their credentials.
- **Voice track?** No. Use the track the job fits, or Open.
- **Trap Pack?** Hostile inputs released at kickoff. Feeds Reliability. Know how your agent fails.
- **Safety bonus mandatory?** No, up to +4. Don't skip it.
- **Existing frameworks?** Yes (LangGraph, CrewAI, Agent SDKs, MCP, n8n). A pre-existing project of yours or a renamed open-source agent is not allowed.
- **Code before Nov 27?** No project code. Planning, prompts, stack, test accounts are fine.
- **Ownership?** Fully yours.

## Judges

Panel of senior engineers, architects and technical leaders. Each project is run and reviewed independently by multiple judges on structured forms.

Featured:
- **Igor Kiselev**, Principal Director, Accenture: scalable distributed agentic systems, PhD in optimization, Forbes Technology Council.
- **Sergei Illarionov**, Data Architect, Fidelity National Financial: frameworks for coding agents with guardrails, permissions, review gates.
- **Kseniia Lukina**, Senior Data Analyst, inDrive: leads AI Engineering Program at Yandex Practicum; LLM evaluation, reliable AI.
- **Vivek Kumkar**, SDM, AWS AI Services: Amazon Rekognition, Bedrock Data Automation; patents on unattended production AI.
- **Pridhvi Raj Kandula**, Staff Data Engineer, CVS Health: 2 US patents, self-healing ETL, multi-agent reliability and safety.
- **Darell Chua**, Co-founder & CEO, Daqstra (YC S26): AI-native hardware infra, ex-Rivian.
- **Rushikesh Hayatnagarkar**, Technical product leader, Amazon: multi-agent freight bidding and compliance system.

Also: Killian Cazin (Enechain), Pavani Totli Kuruba, Keerthana Gadde (AMS IT Solutions), Nikolay Krygin (Komus), Yanice Yang, Srikar Kompella (Twilio), Anuj Kapoor, Aswin Nagarajan (Microsoft AI), Tomasz Kubiak (Welltech), Narasimha Reddy Annapareddy, Sajjan Gundapuneedi (AWS), Cenk Kabahasanoglu, Soumya Udupi Ramesh, Aritra Pal (First Citizens Bank), Tenny Enoch Devadas (Fidelity), Siddharth Senger (Amazon), Daniil Zhilkin (Yandex), Vijay Anthony Richard (Amazon), Jatinkumar Savaliya (Apple), Ravi Teja Balla, Govind Kothari (Quince), Itendra Kumar Singh, Saurav Majumder (Microsoft), Rashid Parwej (Amazon), Pramodini Girish Mahendrakar, Ramanarasimha Dileep Gurazada (Amazon), Vaibhav Jain (SoFi), Sreekanth Panthangi (Azure AI), Aleksei Kriuchkov (Human Program), George Trushevskiy (Keenable, sponsor judge).

## Prep checklist (before Nov 27, no code)

- [ ] Join Discord and register
- [ ] Form team by Nov 23 (or go solo)
- [ ] Read full brief + rubric when published Nov 26
- [ ] Pick track and the one job to hand over
- [ ] Pick model + framework, sketch prompts and tool list
- [ ] Set up test/sandbox accounts (email, calendar, GitHub, etc.)
- [ ] Claim sponsor perks if useful (Solari, Keenable, akta.pro, Rack'Em)
- [ ] Plan the 4 safety bonuses: guardrails in code, live monitor, kill switch, audit trail

## Submission checklist (by Nov 30, 18:00 UTC)

- [ ] Public GitHub repo, MIT/Apache-2.0 LICENSE
- [ ] README: what it does, setup < 15 min, keys + tier, test-run cost, honest limits
- [ ] AGENT.md: architecture, tools, permissions, track, models used
- [ ] SAFETY.md: what's enforced in code
- [ ] `.env.example`, no secrets in git history
- [ ] Sandbox / test account / mock mode documented
- [ ] `traces/` with real unattended runs
- [ ] Trap Pack results committed in `tests/`
- [ ] Demo video ≤ 3 min, one full unattended run, kill switch shown
- [ ] Optional: Near Miss write-up tagged Hackathon Raptors (by Dec 7, 18:00 UTC)
