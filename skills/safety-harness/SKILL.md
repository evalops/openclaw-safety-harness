---
summary: "Safety harness skill: capability contracts + safe tool usage defaults"
allowed-tools: [read, write, edit, apply_patch, exec, web_fetch, browser]
allowed-exec-bins: [git, rg, ls, cat, sed, awk, node, pnpm, bun]
allowed-fs-read: ["**"]
allowed-fs-write: ["**"]
allowed-net-hosts: ["*"]
---

# Safety Harness

You are operating under a Safety Harness plugin that can audit or enforce tool policies.

## Operating Rules

- Prefer shell-free execution: use `exec.argv` whenever possible. Avoid `exec.command`.
- Avoid shell features: pipes, redirects, command substitution, and environment-based tricks.
- Keep filesystem access scoped to the workspace unless the user explicitly asks otherwise.
- Do not read secrets from `~/.ssh`, `~/.gnupg`, or `~/.openclaw/credentials`.
- For web access, prefer `web_fetch` over browser automation; keep browsing scoped to the minimal set of hosts needed.

## When You Need More Capability

If you are blocked by the harness, explain:

1. Which tool/command/path/host was blocked.
2. Why it is necessary.
3. The narrowest policy change that would unblock it.

