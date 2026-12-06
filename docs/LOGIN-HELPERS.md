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
    "timeout_seconds": 300,
    "methods": [
      { "id": "qrcode", "label": "扫码" },
      { "id": "sms", "label": "短信验证码" },
      { "id": "cookie", "label": "粘贴 Cookie" }
    ]
  }
}
```

`login_helper: null` removes it. `command` must be an absolute executable inside a sync
root; it shares the source file ownership/path/permission checks (without the source's
256 KiB file size limit). There are at most 16 arguments, each at most 256 characters.
Timeout defaults to 300 seconds and ranges from 1 to 900. Paths above are placeholders.
Only admins receive `command` and `args` in app detail/list responses; supply secrets through prompts.
Optional `methods` contains at most eight `{id,label}` entries with unique IDs matching
`^[a-z0-9_-]{1,32}$` and nonempty labels of at most 32 characters. Omitted or empty
means a single default method. With a nonempty list, `POST /login` requires a configured
`method`; missing/unknown values return 400 before spawning. The Web dialog offers a
segmented picker, remembers the last successfully started method per app in localStorage,
and falls back to the first method if that saved choice was removed. Admins can edit
the JSON method list or apply the catbus preset shown above.

If xhs QR confirmation fails upstream (including a qrcode finish error saying `成功`),
choose SMS or Cookie in the dialog. SMS bypasses the QR finish path; the helper does
not reinterpret that upstream QR error as success.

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
{"type":"error","code":"RISK_CONTROL","message":"需要验证","hint":"在浏览器里完成验证后重试"}
```

QR uses exactly one of `data` or PNG `image`. The example image string illustrates the
wire shape; a real helper must send valid image bytes. Prompts support `text`, `password`,
`code`, `choice`, and optional base64 PNG/JPEG/WebP/GIF captcha `image`. Images are limited
to 512 KiB decoded, labels/status/error messages to 4096 characters, ids to 128, choice
options to 64 strings of 256 characters, and simultaneous pending prompts to 16. Prompts
have no `value` field. Errors may include optional `code` and `hint` strings (each at most
4096 characters); these are redacted, retained in polling/WebSocket events, and displayed
alongside the message in the Web dialog. Values have the usual vault key/value limits (200 keys; key 128,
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

| Argument                         | Purpose                                                                                              |
| -------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `--platform <platform>`          | Required platform, e.g. `xhs` or `xianyu`.                                                           |
| `--catbus <absolute executable>` | Required path to catbus-cli 0.3.0.                                                                   |
| `--catbus-home <dir>`            | Real store directory; otherwise inherited `CATBUS_HOME`, then `~/.catbus`.                           |
| `--account <name>`               | Real store account alias; otherwise current account, then `default`.                                 |
| `--no-install`                   | Return isolated login credentials without installing into the real store.                            |
| `--map <resultKey>=<vaultKey>`   | Repeatable result rename, e.g. `--map cookie=cookies_str`. Unmapped keys retain their default names. |
| `--only-mapped`                  | Emit only explicitly mapped result keys; requires at least one mapping.                              |

Mapping sources are `cookie`, `user_id`, and `nickname`. Keys must match
`[A-Za-z_][A-Za-z0-9_.-]{0,127}`; `__proto__`, `prototype`, and `constructor` are rejected.
Duplicate sources, duplicate targets, and collisions with emitted default keys are errors
before catbus starts. For a linked source expecting only `cookies_str`, configure
`"--map", "cookie=cookies_str", "--only-mapped"` in helper args. Mapping changes only
`result.values`; installation still uses the original cookie header. The helper's
configured arguments remain subject to the 16-argument server limit above.

Catbus defaults to JSON output (`-o/--output json|jsonl`); `--format` is not supported.
The adapter supports the platform's available `qrcode`, `sms`, and `cookie` methods:

- QR: `catbus <platform> auth login --method qrcode -a happyclaw` runs
  without a TTY and polls until confirmation. Catbus prints terminal QR art to **stderr**
  and saves its PNG in `cache/<platform>/qrcode.png`. The adapter watches the PNG for
  changes and emits images. Known progress lines become constant status messages;
  terminal art, paths, account details, and unknown logs remain hidden. QR expiry
  automatically starts a fresh invocation up to **three retries** (four attempts total),
  removing the previous PNG first and emitting the new QR. Retry status includes
  `二维码已过期`. After the fourth expiry, the terminal error clearly says
  `二维码已过期，已重新获取 3 次，请重新开始登录`. Retries share the server's original
  overall session timeout; they never reset it. Other errors are not retried.
- xhs QR risk verification: after scanning/confirming, HTTP 461/471 with
  `verifyType 120` makes catbus send an SMS and read **one stdin line** per answer,
  including without a TTY. The adapter keeps QR/SMS child stdin open, strips ANSI
  escapes from complete stderr lines, and translates the known SMS instruction into
  `{"type":"prompt","id":"verify_code","kind":"code","label":"短信验证码（已发送到 138****8000）"}`.
  Only a safely masked phone is retained; other phone text becomes `账号绑定的手机`.
  Each answer is written as one line without being echoed in events. Empty answers
  abandon verification; cancelling the session terminates the process group. Wrong
  codes produce a fresh `verify_code` prompt labeled `短信验证码（还剩 2 次）`, then
  `短信验证码（还剩 1 次）`. The upstream limit is three attempts, with a five-minute
  stdin read timeout per answer; HappyClaw's overall session deadline still applies.
  Retry error text stays hidden. Child exit while waiting for an answer cancels the
  pending input read; no answer or timer resets the overall helper deadline.
- SMS: catbus's shared `smsLogin` supports non-TTY two-step login: first `--phone`,
  which saves a ten-minute intermediate state at
  `cache/<platform>/sms-web-happyclaw.json`; then a second invocation with `--code`.
  Verified against the published npm `catbus-cli@0.3.0` source:
  `dist/core/login.js` (`smsLogin`, `smsState`) saves/loads/clears this state;
  `dist/platforms/xhs/web/commands.js` (`loginSms`) restores phone, cookies, device and
  `pc_dsl` before verification. Both calls use the same account and isolated
  `CATBUS_HOME`, kept alive until the entire helper ends. The adapter emits `phone`
  (text, `手机号`), then `sms_code` (code, `短信验证码`) prompts. This is
  supported by the default xhs main scope; the normal SMS code is passed with `--code`,
  not on stdin. Its phone-bearing sent log becomes the constant status `短信验证码已发送`.
  Xianyu's QR handler has no stdin reads and no SMS method. Other platform-specific
  risk verification/captcha flows, creator scopes, password, OAuth and API-key
  methods are unsupported by this adapter and fail safely. It does not emulate a TTY.
- Cookie: asks for `cookie` (password, `粘贴浏览器里的 Cookie`) and sends the value to `--cookie -` via stdin,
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

On nonzero exit (or `ok: false`), the adapter reads the stdout JSON envelope's
`error.code`, `error.message`, and optional `error.hint`. It never forwards `detail`
or raw stderr. Diagnostics mask cookie/assignment strings, token fields, bearer/basic
credentials, long hex/base64 runs, and phone numbers before truncating to protocol limits.
Missing or invalid envelopes produce `CATBUS_FAILED` with a safe generic message.

Inspected **0.3.0** QR messages and error codes:

| Source / condition             | Actual catbus text or code                                                                                                   | Adapter behavior                                                                                                                          |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Both platforms, scanned        | `[catbus] 已扫码，请在手机上确认`                                                                                            | Status `已扫码，等待确认`.                                                                                                                |
| xhs, QR ready                  | `[catbus] 请用小红书 App 扫码并确认。二维码图片：<path>`                                                                     | Status with the instruction only.                                                                                                         |
| xianyu, QR ready               | `[catbus] 请用闲鱼 App 扫码（左上角 → 扫一扫）并确认。二维码图片：<path>`                                                    | Status `请用闲鱼 App 扫码并确认`.                                                                                                         |
| xhs, device initialization     | `[catbus] 正在初始化小红书游客设备（首次需要几秒）`                                                                          | Constant status.                                                                                                                          |
| xhs, verification              | `[catbus] 小红书要求短信验证（verifyType 120），正在准备验证…` / `[catbus] 短信验证通过，继续登录`                           | Constant statuses; stdin stays open for verification.                                                                                     |
| xhs, SMS verification prompt   | `[catbus] 验证码已发送到 <masked phone>，请输入 6 位短信验证码（空行放弃）：` (or `到账号绑定的手机`)                        | Safe `verify_code` prompt; answer plus newline goes to the same child.                                                                    |
| xhs, wrong verification code   | `[catbus] <error message>，请重新输入（还剩 N 次）：` (`N` = 2, then 1)                                                      | New `verify_code` prompt with remaining tries; upstream error text stays hidden.                                                          |
| Both, QR expired               | `AUTH_REQUIRED` (exit 3), `二维码已过期`, hint `重新执行 catbus <platform> auth login`                                       | Retry QR login only. A QR-specific expiry code/message is also recognized; generic `AUTH_EXPIRED` does not imply QR expiry.               |
| Poll deadline                  | `AUTH_REQUIRED` (exit 3), `登录超时` (xhs) / `扫码超时` (xianyu)                                                             | Terminal error, no retry. Xianyu also has `扫码超时，未完成登录` after confirmation without a usable token/session.                       |
| Risk / need verification       | `RISK_CONTROL` (exit 5); e.g. xhs `小红书要求人机验证（HTTP 471）`, xianyu `闲鱼风控拦截，需要滑块验证：…`                   | xhs QR verifyType 120 drives SMS prompts; other risk errors remain sanitized terminal diagnostics.                                        |
| xhs SMS verification abandoned | `RISK_CONTROL`, `没有输入短信验证码，已放弃验证`                                                                             | Terminal error after an empty answer, upstream EOF or read timeout.                                                                       |
| xhs wrong verification code    | `RISK_CONTROL`, `小红书短信验证失败：<upstream msg>`                                                                         | At most three code attempts; final structured error is sanitized.                                                                         |
| Cancellation                   | Neither QR handler defines a dedicated cancelled error; shared write confirmation uses `CONFIRM_REQUIRED` (exit 2), `已取消` | Preserve structured errors. User cancellation of a HappyClaw session remains `LOGIN_CANCELLED`; do not infer QR expiry from cancellation. |
| Bad arguments / fallback       | `USAGE` (exit 2); adapter fallback `CATBUS_FAILED`                                                                           | Terminal diagnostic; mapping argument errors also use `USAGE`.                                                                            |

The adapter removes the private store before emitting a result and
also cleans up on SIGTERM/SIGINT; a forced kill or host crash can leave temporary files,
which the host's temporary-directory cleanup policy should handle. HappyClaw retains the
encrypted vault result; the installed credentials also remain in catbus's real store
unless `--no-install` is used. Platform network login was not exercised. Protocol
translation is tested in `tests/catbus-login-helper.test.ts` with a strict fake whose
accepted options come from captured catbus-cli 0.3.0 help. The opt-in integration suite
checks those options against live help, sends all helper command shapes through the
helper's own argument builder and real parser with `--help`, and exercises `auth status`
and account activation in a temporary `CATBUS_HOME` without platform login. It also checks
the installed source's progress/error contracts, tests real CLI usage failures through
the helper, and runs the published xianyu QR handler/PNG renderer/logger/error serializer
through four expiry attempts with synthetic HTTP responses and bootstrap/clock stubs.
The strict fake also drives QR/SMS stdin verification, wrong-code retries, blank answers,
EOF, child exit and cancellation. The real-package integration exercises the published
`passSmsVerify` (including its default non-TTY `readVerifyCode`) with synthetic security
bootstrap/HTTP, and runs the shared `smsLogin` in separate processes to verify persisted
`--phone`/`--code` state and cleanup. These checks require no live SMS or platform account:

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
