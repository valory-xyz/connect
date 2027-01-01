# Agent UI

The server serves `connect/assets/ui/` at `/`. What sits there is the
**connect-ui build** from
[agent-ui-monorepo](https://github.com/valory-xyz/agent-ui-monorepo), committed exactly as published.

This document lives outside that directory on purpose: updating the UI means
*replacing the directory*, and a contract stored inside it would be deleted by
the first person who followed it.

## Updating the UI

**Replace the contents of `connect/assets/ui/`** with the new release's
`connect-ui-build.zip`, exactly as it is published (the layout Pearl's other
agents use, e.g.
[trader's `ui-build/polystrat`](https://github.com/valory-xyz/trader/tree/main/packages/valory/skills/trader_abci/ui-build/polystrat)):

```
connect/assets/ui/
├── index.html          <- required: what the server serves at /
├── assets/             <- JS/CSS the build references
├── images/
└── favicon.ico
```

That is the whole integration — no code, packaging, or route changes:

- **Serving.** The directory is read into memory once at boot and served from
  there. Two consequences worth knowing:
  - **Every file in the directory is published**, at its path under `/`. A build
    that ships sourcemaps or a config file ships them to the operator too.
  - **There is no SPA history fallback.** `/` serves `index.html`; any other
    unknown path is a 404, *not* `index.html`. A build that uses browser-history
    routing will 404 on refresh and on deep links — use hash routing. (A client
    route named `/settings` would in any case be answered by the API, which
    keeps precedence.)
- **Packaging.** The PyInstaller spec bundles all of `connect/assets`, so
  whatever lands here ships inside the binary.
- **Endpoints.** The API routes are registered before the UI, which is a
  catch-all registered last, so the UI can never shadow them.

If the directory exists but has no `index.html`, the server logs a warning and
serves the API alone — in a packaged build that is a packaging bug, not a
configuration.

## What the UI can call

Same-origin `fetch` from this page, no token needed — the endpoints below are
open or origin-gated. The bearer token belongs to the agent session and must
never be embedded in the UI.

| Endpoint | Purpose |
| --- | --- |
| `GET /settings` | current settings: `{"protected": {"mode", "whitelist"}, "harness", "harnesses", "minutes_per_run"}` (hide the Minutes per run field when a Connect answers without `minutes_per_run`). `harness` is one of `claude_code_cli`, `codex_desktop`, `claude_code_desktop`, `codex_cli`, `ocb_cli`, and the harness select must offer each — a test pins every value against the bundle. `harnesses` lists every harness in display order as `{id, available, unavailable_reason?}`, `unavailable_reason` being `windows_unsupported`, `model_unavailable` or `bubblewrap_missing` (Linux without `bwrap`); a connect-ui that does not know a code shows its fallback, so the bundle must have text for each (a test checks every `UnavailableReason` against the bundle); an unavailable one is shown disabled, and may still be the saved `harness` |
| `PATCH /settings` | merge-patch of `harness` and `minutes_per_run` (a whole number >= 0, else a 422), answered with the same shape as `GET`. A harness that is unavailable is refused with a 400 naming the reason. **The protected settings are read-only:** a `protected` key (mode or whitelist, or `null`) is refused with a 422, and so is a `password` key — no route takes one |
| `POST /session` | open an agent session → `{launched, harness, requested, session_id, reason?, error?}` (`reason` only when nothing opened: `not_installed`, `none_opened`, `not_opened`, `install_failed`, `install_pending` or `launch_failed`, with `error` in fixed words): `requested` is the harness asked for, `harness` the one that opened — they differ when a launch falls back to another harness, and are equal when nothing opened. An optional `{"harness": …}` overrides the preference for that launch alone, and opens there or not at all; an optional `{"prompt": …}` (its limit in the README's `POST /session`; a longer one is a 400) is typed into the session |
| `GET /healthcheck` | `{"is_healthy": bool}` — false until the workspace is provisioned |
| `GET /funds-status` | balances against the funding requirements |

`GET /wallet` and the signing routes require the bearer token and are **not**
for the UI.

**Wallet addresses are Pearl's job, not this UI's.** The agent EOA and the
per-chain safes are shown by Pearl's own agent-wallet section, which is also
where funding happens. This page does not display them, and no endpoint it is
allowed to call exposes them.

### Error shapes

Both are `{"detail": …}`, but `detail` is not always a string:

- **4xx we raise** (403, 503, and a 400 for an unavailable harness) — `detail`
  is a plain string, safe to show.
- **422 from request validation** (a `protected` key, an unknown field) —
  `detail` is a *list* of pydantic error objects. Rendering it directly gives
  the operator `[object Object]`; read `msg` off each entry.

## Conventions worth keeping

- Never ask for a password: Connect takes none. Show `protected` read-only;
  nothing the page sends can change it.
- Show a failed `POST /session` (`launched: false`) as a dismissable error: a
  deep link that will not open is the operator's environment, not a server
  fault.
- Wait for `GET /healthcheck` to report healthy before offering to start a
  session — the server refuses with 503 until the workspace is ready.
- Do not offer controls over state you have not read. If `GET /settings` fails,
  disable the harness and minutes-per-run forms rather than leaving them live
  over nothing.
