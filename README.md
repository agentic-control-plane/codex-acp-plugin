# Agentic Control Plane for Codex CLI

Check Codex shell commands against your rules before they run. [Agentic Control Plane](https://agenticcontrolplane.com) (ACP) can allow a call, hold it for approval, or deny it. Current Codex builds also expose edits and MCP calls to hooks. [Coverage depends on your version](#what-codex-limits).

**Codex skips untrusted hooks.** After setup, run `/hooks` in Codex and review the ACP entries. [Verify a call](#verify-your-first-call) before relying on protection.

## Install

Choose one route. The [shared installer](https://github.com/agentic-control-plane/acp-install) sets up Codex directly on macOS or Linux with Node.js. To use this repository’s plugin instead, follow the [manual route](#manual-plugin-install).

**Local, no account.** Decisions and the audit log stay on your machine. Codex can't ask you mid-run, so a call that needs approval is blocked. To allow one your own rule holds, change `~/.acp/policy.json` and run it again. A safety-floor hold can't be allowed this way; run that command yourself. If `~/.acp/credentials` already exists, this machine stays connected and calls still go to that workspace, even with `--local`. If you connect a workspace later, the buffered local history uploads to it, including up to 500 characters of each call's arguments.

```bash
curl -sf https://agenticcontrolplane.com/install.sh | bash -s -- --only=codex --local
```

**Connected, with shared policy and activity.** Approve the device in your browser. This route also installs the MCP entry and the `codex-acp` launcher for model costs.

```bash
curl -sf https://agenticcontrolplane.com/install.sh | bash -s -- --only=codex
```

## Verify your first call

1. Restart Codex. Run `/hooks`, review the ACP entries and trust them if they match what you installed. Repeat this check after rerunning the installer.
2. Ask Codex to **run `pwd` with its shell tool**. Running it yourself bypasses the agent hook.
3. Look for the decision in `tail ~/.acp/audit.jsonl` (local) or [Activity → Calls](https://cloud.agenticcontrolplane.com/activity) (connected). If you see `UNGOVERNED` or “not protected yet”, the command running is not proof that ACP checked it.

## What the connected plugin adds

- **Log.** Each command is recorded with identity and session.
- **Control.** Server-side policy can deny a command or hold it for your approval. A hardline floor refuses catastrophic commands (`rm -rf /`, `mkfs`, fork bombs) and no configuration can allow them.
- **Read your own numbers.** The bundled ACP MCP server gives Codex your workspace's cost and audit data (`acp_cost`, `acp_audit`, `acp_optimize` and others), so an agent can report on its own spend.

Companion to the [Claude Code plugin](https://github.com/agentic-control-plane/claude-code-acp-plugin) and the [Hermes plugin](https://github.com/agentic-control-plane/hermes-acp-plugin). Same backend, dashboard and rule keys, across every harness ACP supports ([coverage matrix](https://agenticcontrolplane.com/coverage)).

## Manual plugin install

Use these commands inside Codex instead of the shared installer:

```
/plugins marketplace add agentic-control-plane/codex-acp-plugin
/plugins install agentic-control-plane
```

Then connect (about 2 minutes):

```
$acp-connect
```

Or by hand: get a token at [cloud.agenticcontrolplane.com/plugin/authorize](https://cloud.agenticcontrolplane.com/plugin/authorize) and write it to `~/.acp/credentials` (`chmod 600`).

Review the two `govern.mjs` entries in `/hooks`, then [verify your first call](#verify-your-first-call).

## How it works

| Component | Behavior |
|---|---|
| `PreToolUse` hook | POSTs the command to `/govern/tool-use` before it runs. `deny` blocks it with the policy reason. An `ask` blocks with an approval link: approve on the dashboard (or from the notification email), re-run, and the grant admits it. |
| `PostToolUse` hook | POSTs the result to `/govern/tool-output` for audit, redaction logging and DLP scanning. |
| MCP server (`acp`) | Streamable HTTP at `api.agenticcontrolplane.com/mcp`. Sign-in is MCP OAuth: Codex opens the browser, you approve, and calls are attributed to you. Mostly read-only tools. `acp_propose_rule` drafts a rule for you to confirm in the console and never applies policy itself. |
| Skills | `acp` (how it works), `acp-connect` (setup), `cost-xray` (read your own spend). |

## What Codex limits

- **Coverage.** On current Codex builds the hook fires for shell commands, `apply_patch` edits, MCP calls and other local tools. Older builds fire it for shell only. Hosted tools such as web search never reach a hook; the MCP connector's `acp_check` is the route for those. See the [Codex hooks docs](https://developers.openai.com/codex/hooks) and the [coverage matrix](https://agenticcontrolplane.com/coverage).
- **Approvals.** Codex's hook parser acts on `deny` only. There's no inline `ask` prompt like Claude Code's. ACP turns an `ask` into a deny that carries the approval link. After you approve, the identical re-run passes.
- **No token injection.** Codex rejects `updatedInput`, so ACP's scoped vendor-token injection (GitHub and others) is off under Codex. Your local credentials work as before.
- **If the gateway is unreachable.** Interactive sessions proceed with a loud `UNGOVERNED` warning, and a record goes to `~/.acp/lapse.log`. The plugin has no offline floor, so nothing is applied during that window. Sessions in `bypassPermissions` or `auto` mode count as unattended and stay blocked, with a message saying why. On a machine that has never reached ACP (no `~/.acp/first-contact` yet), every session proceeds with a "not protected yet" notice and a `lapse.log` record, unless `ACP_FAIL_MODE=closed` or `~/.acp/failmode` says `closed`, or `~/.acp` can't be written. An install upgraded from an earlier version counts as never-connected until its first answer from ACP. For unattended deployments, especially ones that supply `ACP_BEARER_TOKEN` in the environment, set `ACP_FAIL_MODE=closed` in that environment so unattended sessions stay blocked even if `~/.acp` is changed. This is the plugin's behavior; the `install.sh` route uses the shared hook, which fails open in every tier unless `ACP_FAIL_MODE=closed` or `~/.acp/failmode` is set. For a self-hosted gateway, set `ACP_API_BASE` and `ACP_GOVERN_BASE`.

## Enterprise

Codex's `requirements.toml` can carry this hook to every seat as a managed `PreToolUse`/`PostToolUse` hook that users can't remove (`allow_managed_hooks_only`), plus an `[mcp_servers.acp]` allowlist entry by URL. The source can be a system file, a macOS MDM profile, or the ChatGPT Enterprise workspace's managed configuration. Codex enforces the hook config but doesn't ship the script, so your MDM copies `govern.mjs` and a two-line wrapper into the `managed_dir` the config names. Each person enrolls once by signing in at the ACP console and writing their own key to `~/.acp/credentials`, so every call is attributed to a person.

The enrollment-blocking option and the full file are in the guide: https://agenticcontrolplane.com/docs/enterprise/codex

## Proxies and company certificates

If your network sends HTTPS through a proxy, ACP uses it. It reads `HTTPS_PROXY` (and `NO_PROXY`) first, then the proxy the installer saved in `~/.acp/network.json`. If your company inspects HTTPS with its own certificate, set `NODE_EXTRA_CA_CERTS` to that certificate file, or let the installer save it. With none of these set, nothing changes.

## License

MIT
