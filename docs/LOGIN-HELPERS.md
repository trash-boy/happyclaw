# Credential login helpers

HappyClaw delegates platform login to an administrator-installed executable. Install the
executable outside HappyClaw's installation and `DATA_DIR/config`, within a credential
sync root, owned by the service uid and executable, without group/world write permissions.
The path is checked again on every start. Administrators configure helpers on their own
vault apps; there is no cross-user vault access. Owners may run configured helpers from
Web or native clients; guests cannot use any credential endpoint.

## Configuration and roots

The credentials settings page exposes `credentialSyncRoots` to administrators through
`GET/PUT /api/config/system`. The Web setting is persisted in SQLite
`credential_settings` and takes precedence over `HAPPYCLAW_CREDENTIAL_SYNC_ROOTS`
(colon-separated), then disabled. An explicit empty Web list disables sync and helpers,
even with the environment set. The importer `--link`, including dry runs, reads this same
DB setting; a stored setting also takes precedence over its legacy `--sync-roots` option.
Roots must be existing absolute directories, excluding `/`, the install directory and
its descendants, and `DATA_DIR/config` and its descendants. Symlinks are canonicalized.
Changing roots retains existing links and values, marks excluded links
`SOURCE_OUTSIDE_ROOTS`, and stops their file reads/writes until allowed again.

Configure an app through `PUT /api/credentials/apps/:appId/login-helper`:

```json
{
  "login_helper": {
    "command": "/example/credential-helpers/catbus-login.mjs",
    "args": ["--platform", "xhs", "--catbus", "/example/tools/catbus"],
    "timeout_seconds": 300
  }
}
```

`login_helper: null` removes it. `command` must be an absolute executable inside a sync
root; it shares the source file ownership/path/permission checks (without the source's
256 KiB file size limit). There are at most 16 arguments, each at most 256 characters.
Timeout defaults to 300 seconds and ranges from 1 to 900. Paths above are placeholders.
Arguments are configuration visible to the app owner; supply secrets through prompts.

## JSONL protocol

The process is spawned without a shell, with cwd set to its executable's directory.
Environment contains only inherited `PATH`, `HOME`, `LANG`, `TZ` when present, plus a
random `HAPPYCLAW_LOGIN_SESSION_ID`. Descendants must remain in the helper's process group.
HappyClaw writes one JSON object per stdin line:

```json
{"type":"start","app":"service","method":"qrcode"}
{"type":"answer","id":"sms_code","value":"synthetic-code"}
```

`method` is optional, at most 64 letters/digits/underscores/hyphens. Only a pending prompt
id may be answered, once; choice answers must match an option. Answers are never echoed
as events. Helpers emit one JSON object per stdout line:

```json
{"type":"status","message":"Waiting for confirmation"}
{"type":"qr","data":"synthetic-qr-payload"}
{"type":"qr","image":"data:image/png;base64,aGVsbG8="}
{"type":"prompt","id":"sms_code","label":"SMS code","kind":"code"}
{"type":"prompt","id":"account","label":"Account","kind":"choice","options":["primary","secondary"]}
{"type":"result","values":{"cookie":"synthetic-cookie"},"expires_at":"2031-01-01T00:00:00Z"}
{"type":"error","message":"Login was rejected"}
```

QR uses exactly one of `data` or PNG `image`. The example image string illustrates the
wire shape; a real helper must send valid image bytes. Prompts support `text`, `password`,
`code`, `choice`, and optional base64 PNG/JPEG/WebP/GIF captcha `image`. Images are limited
to 512 KiB decoded, labels/status/error messages to 4096 characters, ids to 128, choice
options to 64 strings of 256 characters, and simultaneous pending prompts to 16. Prompts
have no `value` field. Values have the usual vault key/value limits (200 keys; key 128,
value 32768 characters). Unknown event fields or invalid JSON objects fail the session;
non-JSON lines are ignored. Each line is bounded to 710000 bytes and total stdout to
8 MiB. History retains the latest 256 events within 2 MiB; clients should consume it
continuously and advance their cursor to the returned `seq`.

A result upserts supplied keys without deleting others, through the same linked-source
writeback/conflict path as user edits. Each key gets a `login_refresh` audit without its
value. Values and answers enter the output redactor. Helper stderr is drained into a
bounded (16 KiB), redacted server-only diagnostic buffer, never a client event or logger
argument. Result events contain only updated key names. The first result/error is terminal;
exit without a result, timeout, malformed events and limits yield safe error codes.
One login may run per app. Cancel/terminal completion terminates the process group
(SIGTERM, then SIGKILL after one second). Sessions survive client reconnects in memory
for ten minutes after completion; a server restart ends them.

## REST and WebSocket

All operations require an active non-guest app owner and accept the existing native
Bearer session or Web Cookie authentication. Other owners get 404; guests get 403.
Only admins may configure/remove a helper. POST bodies for start are optional.

| Method / path after `/api/credentials/apps/:appId` | Body / response                                                              |
| -------------------------------------------------- | ---------------------------------------------------------------------------- |
| `PUT /login-helper`                                | `{ login_helper }` → `{ success: true }`                                     |
| `POST /login`                                      | `{ method? }` → 201 `{ sessionId }`; already running → 409                   |
| `GET /login/:sessionId?after=0`                    | `{ events, seq, done }`; long-polls up to 20 seconds                         |
| `POST /login/:sessionId/answer`                    | `{ id, value }` → `{ success: true }`                                        |
| `POST /login/:sessionId/cancel`                    | `{}` → `{ success: true }`                                                   |
| `GET /login/:sessionId/qr/:seq`                    | `{ image }` encodes that retained QR event using the existing qrcode library |

Events have monotonically increasing `seq`, starting at 1. Only `seq > after` are returned.
WebSocket pushes `{ type: "credential_login", appId, sessionId, event }` exclusively to the
owner's active non-guest sessions, including the same sequence number for deduplication.
No answers, result values, or stderr appear in these broadcasts. The Web dialog uses
long polling with an extended request timeout and clears submitted secret inputs.

## Reference catbus adapter

`scripts/login-helpers/catbus-login.mjs` wraps the published **catbus-cli 0.3.0** executable.
Required arguments are `--platform <platform>` and `--catbus <absolute executable>`.
Optional arguments are `--catbus-home <dir>`, `--account <name>`, and `--no-install`.
Catbus defaults to JSON output (`-o/--output json|jsonl`); `--format` is not supported.
The adapter supports the platform's available `qrcode`, `sms`, and `cookie` methods:

- QR: `catbus <platform> auth login --method qrcode -a happyclaw` runs
  without a TTY and polls until confirmation. Catbus prints terminal QR art to **stderr**
  and saves its PNG in `cache/<platform>/qrcode.png`. The adapter watches the PNG for
  changes and emits images; terminal art/logs are drained, never forwarded.
- SMS: catbus's shared `smsLogin` supports non-TTY two-step login: first `--phone`,
  which saves a ten-minute intermediate state at
  `cache/<platform>/sms-web-happyclaw.json`; then a second invocation with `--code`.
  The adapter emits phone and code prompts and drives these separate calls. This is
  supported by the default xhs main scope; xianyu has no SMS method. Platform-specific
  TTY-only risk verification/captcha flows, creator scopes, password, OAuth and API-key
  methods are unsupported by this adapter and fail safely. It does not emulate a TTY.
- Cookie: asks for a password-kind prompt and sends the value to `--cookie -` via stdin,
  avoiding cookie contents in the process argument list.

Catbus's normal store is `CATBUS_HOME` or `~/.catbus`, with credentials at
`auth/<platform>/<endpoint>/<account>.json`; `_current` selects the active account.
Credentials contain `scopes.main.cookies` (`name`, `value`, `domain`, `path`, and
`expires`, in Unix seconds or null), tokens, and `user` (id/name). `auth status` returns
`logged_in`, `user`, `method`, and `expires_at` (ISO timestamp or null) and **does not export
cookies**; `auth list` is metadata too. There is no auth export command in 0.3.0.
The adapter checks `auth status`, then reads the resulting store to emit `cookie`,
`user_id`, and `nickname`. It prefers a valid installed-store status expiry, then the
isolated status expiry. If neither is available, it uses the platform session cookie
expiry following catbus's own status logic; other cookies do not determine expiry:

| Platform | Session cookie expiry fallback                                     |
| -------- | ------------------------------------------------------------------ |
| xhs      | `web_session`                                                      |
| xianyu   | First available positive expiry: `cookie2`, `sgcookie`, then `unb` |

No known session cookie expiry means `expires_at` is omitted. In particular, short-lived
tracking cookies and xianyu's refreshable `_m_h5_tk` do not trigger expiry reminders.

For isolation the interactive login runs with a private temporary `CATBUS_HOME` and the
fixed account alias `happyclaw`. After success, the adapter installs the obtained cookie
header via `catbus <platform> auth login --method cookie --cookie -` on stdin in the real
store. Without `--account`, catbus selects the current account, falling back to `default`.
With `--account <name>`, it installs under that alias. The adapter then calls
`auth use <alias>` to activate the installed account (catbus login alone only selects it
when no current account exists), and verifies `auth status` without an account override
in the real store before reporting success. A failed install, activation, or verification
returns an error. Catbus's protection against replacing an alias belonging to a different
user remains in effect; use a different `--account` when needed.

The real store uses `--catbus-home` when configured, otherwise inherited `CATBUS_HOME`,
otherwise `~/.catbus` resolved from the server user's `HOME`. HappyClaw's helper spawn
environment strips `CATBUS_HOME`, so administrators should add e.g.
`"--catbus-home", "/example/catbus-data"` to the helper's configured `args` for a custom
store, and ensure agents/skills use the same store. `--no-install` retains isolated-only
behavior and leaves the real store untouched.

The adapter removes the private store before emitting a result and
also cleans up on SIGTERM/SIGINT; a forced kill or host crash can leave temporary files,
which the host's temporary-directory cleanup policy should handle. HappyClaw retains the
encrypted vault result; the installed credentials also remain in catbus's real store
unless `--no-install` is used. Platform network login was not exercised. Protocol
translation is tested in `tests/catbus-login-helper.test.ts` with a strict fake whose
accepted options come from captured catbus-cli 0.3.0 help. The opt-in integration suite
checks those options against live help, sends all helper command shapes through the
helper's own argument builder and real parser with `--help`, and exercises `auth status`
and account activation in a temporary `CATBUS_HOME` without platform login:

```sh
CATBUS_BIN=/absolute/path/to/catbus npm test -- --run tests/catbus-login-helper.integration.test.ts
```

Without `CATBUS_BIN`, these integration tests are skipped.

Published implementation inspected: [catbus-cli 0.3.0 package](https://registry.npmjs.org/catbus-cli/-/catbus-cli-0.3.0.tgz),
particularly `dist/core/login.js`, `auth-store.js`, `auth-handlers.js`, `paths.js`,
`cli/dispatch.js`, and `platforms/{xhs,xianyu}/web/commands.js`.

## Expiry

Entry metadata and app summaries include `expires_at`, `expired`, `expiring_soon`.
Helper result expiry applies to the supplied values; otherwise a JWT's numeric payload
`exp` determines the ISO timestamp. No decoded JWT payload is stored or returned.
Every value replacement (including source sync) recomputes expiry; metadata-only edits
preserve it. `expired` means at/before now; `expiring_soon` means within seven days,
including already expired entries. Apps with either flag sort first and Web shows badges.
The minute scan reuses Web Push to notify active non-guest owners of exposed or linked
entries within seven days (including expired). A private persisted per-entry expiry marker
prevents duplicate delivery attempts across scans/restarts; a new expiry allows another
notice. Push contains only a generic reminder and links to the credentials settings page;
no key names or values leave the vault. Owners without a push subscription receive no
notification. Delivery is best effort, one attempt per entry/expiry.
