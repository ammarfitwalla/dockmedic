# DockMedic — Project Overview

In simple terms: **DockMedic is a small command-line tool that notices when one of your Docker containers breaks, figures out why, and asks you before fixing it.**

Think of it like a **doctor for your apps running in containers**:

1. **It watches.** You leave it running. If a container crashes, gets killed for using too much memory, or becomes unhealthy, it takes notice.
2. **It investigates.** It reads the container's logs and basic info, then asks an AI: "What went wrong?" The AI can look around, but it can't change anything.
3. **It makes a proposal.** It comes back with something like: *"I think this ran out of memory. Suggested fix: restart this container."*
4. **It asks you.** It shows you the exact action — no AI prose, just the concrete fix — and waits for you to type yes or no. Nothing happens without your approval.
5. **It does the fix and checks.** If you say yes, it restarts the container and then verifies it's stable. If the tool gets killed halfway through, you can resume it and it won't blindly repeat the action.

## Why it's not just "ChatGPT for logs"

- The AI is treated as untrusted. Even if it's tricked by a malicious log message, it can't target a different container or run arbitrary commands — hard-coded rules check everything first.
- It hides secrets from the logs before sending them to the AI.
- It respects budget limits so a crash loop can't run up a huge bill.
- It comes with measurements: a set of test failures and red-team attacks, run repeatedly, with a comparison against a simpler "one prompt" approach — so you can show *evidence* it works, not just a demo.

## What it isn't

A web dashboard, a Kubernetes tool, a production monitoring system, or a distributed agent system. It's a local CLI for a developer's machine, designed to be small, safe, and honest about its limits.

## Why it's a good portfolio project

It demonstrates that you can build with LLMs *responsibly* — deterministic guardrails, human approval, crash recovery, and measured results — which is exactly what interviewers want to see beyond "I called an API."
