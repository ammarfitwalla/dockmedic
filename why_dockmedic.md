# Why DockMedic, if ChatGPT can read logs?

For one incident on your own machine, pasting logs into ChatGPT is fine. Often it’s faster. DockMedic isn’t trying to beat that.

What pasting can’t do:

- **It needs a human to notice.** DockMedic watches Docker and triages the failure at 3 a.m. — but it still waits for approval before touching the container.
- **It can leak secrets.** Pasted logs often contain passwords and tokens. DockMedic does best-effort redaction before anything reaches an LLM.
- **It sees only the logs.** DockMedic also gathers bounded signals: exit code, OOM flag, restart count, health, and environment variable **names** — never the values.
- **It can’t act at all.** ChatGPT can’t touch your container. DockMedic can, but only through allowlisted actions, with your approval, a durable ledger intent written before the action, crash-safe reconciliation, and cost/breaker caps.

Honest caveat: redaction is best-effort, and DockMedic is a portfolio CLI, not a production safety guarantee.

## What I'd say in an interview

> “At 3 a.m. a container dies after a reboot because the database wasn’t ready. DockMedic watches the Docker event, records the incident and bounded evidence, redacts secrets best-effort, then runs a single-agent triage step inside a deterministic pipeline. It proposes the likely cause and a restart.
>
> The model does not choose the target. Policy attaches the container from the incident, so a model-supplied target is rejected. The action still needs a human yes. Today that means a terminal prompt, so the watcher waits until someone answers. That is deliberate: no unattended mutations. A remote approval channel like Slack is the obvious next step.
>
> If the process dies after Docker restarted but before the ledger was updated, resume checks container state. If the state shows the restart already happened, it reconciles instead of repeating it. If not, it asks for approval again. So I describe it as at-least-once delivery with idempotent, state-guarded actions — not exactly-once.
>
> Limits: a restart may fix the DB-not-ready case, but it is not a real fix for an OOM kill or a missing env var. For OOM it is temporary; for missing env it should be report-only. That is why a future `print_patch` action makes sense: print a suggested compose/env change for human review, still not auto-applied.”
