# Issue Tracker: Local Markdown

PRDs and agent-ready implementation tickets live as Markdown files under `./scratch/`.

## Conventions

- One milestone/feature per directory: `./scratch/<feature-slug>/`
- Master PRD: `./scratch/<feature-slug>/PRD.md`
- Tickets: `./scratch/<feature-slug>/issues/<NN>-<slug>.md` (numbered `01`, `02`, ...)
- Each ticket header includes:
  - `Status:` (`ready` | `in-progress` | `blocked` | `review` | `done`)
  - `Wave:` (execution wave; tickets in the same wave with satisfied `Depends on:` may run in parallel)
  - `Depends on:` (ticket numbers that must be `done` first)
  - `Owns:` (exclusive file/directory paths this ticket edits—avoids merge conflicts across parallel agents)
- Append handoff notes, verification output summaries, and snapshot justifications under `## Comments`.

## Agent Wake-Up Protocol

When woken to execute a ticket:
1. Read `AGENTS.md`, `CONTEXT.md`, `SPEC.md`, relevant `docs/adr/*.md`, and your ticket file.
2. Verify all `Depends on:` tickets have `Status: done`.
3. Flip your ticket to `Status: in-progress`.
4. Stay strictly within `Owns:` (unless fixing a minor shared test helper, which you must note in `## Comments`).
5. Run the ticket's `Verify` command **and** `make verify`.
6. Update `Status: done` and append a concise summary under `## Comments`.
