# PatchDrop

A desktop home for Linux kernel patches and RFCs. Drop your patches, get
plain-English checks and the right maintainers, send a test to yourself,
submit, follow the review, and post v2 with the collected tags in one click.
You never touch `.gitconfig`, `get_maintainer.pl` flags, Message-IDs or SMTP
ports.

PatchDrop runs on Linux (x86_64 and aarch64), macOS and Windows. It uses
the community's own tools under the hood: [b4](https://b4.docs.kernel.org/),
the kernel tree's `checkpatch.pl` and `get_maintainer.pl`,
[lore.kernel.org](https://lore.kernel.org) and Patchwork.

## What it does

| View | What you get |
| --- | --- |
| **Connect email** | kernel.org web relay (verify once with an emailed code, no SMTP) or your own account with an app password. Secrets stay in the OS keychain. |
| **Drop, Check, Send** | Drop `.patch` files, a folder or pick a branch. Toggle *Fix / Patch* ↔ *Design Proposal / RFC*. Maintainers and lists appear as removable pills, checkpatch findings become plain-English tips, trivial whitespace is fixed for you. Write a cover letter and testing notes, **Send Test to Myself** (`b4 send --reflect`), then **Submit to Maintainers**. |
| **My Submissions** | Status per series (Sent → Under Review → Changes Requested → Acked/Reviewed → Applied), kernel test robot and Patchwork CI badges, new-reply counts, collected approval tags. |
| **Thread** | The lore discussion as a clean chat: no headers, signatures or `>>>` noise; review comments pinned under the diff lines they quote; questions, suggested alternatives and `Acked-by`/`Reviewed-by` highlighted. Reply in a text box; PatchDrop wraps at 75 columns, quotes properly and threads it. |
| **One-click v2** | *“2 new approval tags collected — ready for v2.”* Click, drop the revised patches (or pick the updated branch): the version bumps, tags are applied, a range-diff changelog is written and v2 threads onto v1. |

Every email leaves only through one confirmation dialog that shows exactly
what will be sent. Nothing is ever sent without your click.

**Sign-off (DCO).** Before a series can be submitted, you read the
[Developer Certificate of Origin 1.1](https://developercertificate.org), tick
*I certify the Developer Certificate of Origin 1.1 for these patches* and click
Certify. PatchDrop then adds `Signed-off-by: Your Name <you@example.org>` (your
From identity) at the end of each patch that lacks it, after the author's own
sign-off, never reordering or doubling one. Sending someone else's patch keeps
them as the author (`From: Author` in the mail body). Every new version needs a
fresh tick. PatchDrop never adds AI or tool attribution to your patches, cover
letters or replies. Signing mail with [patatt](https://github.com/mricon/patatt)
is a separate, optional setting (always on with the kernel.org relay).

## AI assistants (MCP)

PatchDrop embeds a local [Model Context Protocol](https://modelcontextprotocol.io)
server so Claude Code, Claude Desktop or Cursor can work alongside you:

| Tool | Does |
| --- | --- |
| `stage_patch` | Load patch files or a branch, focus the app, run the checks |
| `set_submission_metadata` | Fill cover letter, PATCH/RFC mode, testing summary, changelog |
| `get_preflight_status` | Plain-English check results and the detected recipients |
| `list_submissions` | Everything with review status, CI results, unread replies |
| `get_rfc_discussion` | The cleaned thread, inline comments and harvested tags |
| `draft_thread_reply` | Put a reply in the app's reply box for you to edit |
| `request_user_send_approval` | Open the confirmation dialog in the app, and nothing more |

**Guardrail:** no tool can send anything. The MCP server only holds an
interface without a send method, it is compiled against the core *without*
the send code, and `request_user_send_approval` merely opens the dialog. The
test in `crates/patchdrop-mcp/tests/guardrail.rs` drives every tool and a set
of hostile calls against a live instance and proves that the mail server is
never contacted, b4 is never asked to send, and approvals stay pending.
Assistants can't sign off either: certifying the DCO is not part of that
interface, text they provide with a `Signed-off-by:` line is refused, and
`get_preflight_status` only reports a missing sign-off or certification.

Connect it (paths are shown, ready to copy, in *Settings → AI assistants*):

```sh
claude mcp add patchdrop -- /path/to/patchdrop --mcp-stdio
```

```json
{ "mcpServers": { "patchdrop": { "command": "/path/to/patchdrop", "args": ["--mcp-stdio"] } } }
```

The app also serves MCP on `127.0.0.1` (streamable HTTP) with a bearer token
written to `mcp.json` in its data folder; browser origins are rejected.

## Privacy

No telemetry. PatchDrop talks only to lore.kernel.org, Patchwork
(patchwork.kernel.org, patchwork.freedesktop.org) and the mail service you
connect. Passwords and signing keys are stored in the OS keychain and are
written to disk only as a 0600 file for the length of one command. They are
redacted from every log and error message.

## Layout

```
crates/patchdrop-core   patch parsing, checkpatch translation, recipients, lore/Patchwork
                        sync, thread cleanup, replies, rerolls, the b4 workspace, and the
                        human-approval send gate (`send` feature)
crates/patchdrop-mcp    MCP server (stdio bridge + localhost HTTP); no send capability
src-tauri               Tauri v2 app: commands, keychain, background sync
src                     React + TypeScript + Tailwind + shadcn/ui front end
```

Each submission is staged in its own sparse git worktree of your kernel tree
(on a `patchdrop/…` branch), so your checkout, branches and stashes are never
touched.

## Development

Requirements: Rust (stable), Node 22+, git, perl, Python 3, and on Linux the
WebKitGTK 4.1 development packages.

```sh
npm ci
npm run tauri dev          # the desktop app
npm run dev                # the UI alone in a browser, on a fixture backend

cargo test -p patchdrop-core --features send          # unit + end-to-end (needs b4: PATCHDROP_B4=/path/to/b4)
PATCHDROP_GUARDRAIL_STANDALONE=1 cargo test -p patchdrop-mcp
npm test && npx playwright test
```

The end-to-end test runs real git and b4 against a stub kernel tree, a mock
SMTP server and a mock lore/Patchwork. It covers stage, reflect, send, review,
tag harvest, v2 reroll and a threaded reply. `tests/real_kernel.rs` (ignored by default) stages
a real series on a real kernel tree and reflects it to a local mock.

## License

MIT. b4, checkpatch.pl and get_maintainer.pl are separate programs run as
subprocesses under their own licenses (GPL-2.0).
