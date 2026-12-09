# nono-approver

A web page that answers [nono](https://github.com/Agent54/nono) approval
webhooks (protocol v1): network hosts, endpoints, commands, file access, unix
sockets, denied-paths reviews and restart offers.

It runs in two ways. With no configuration it is the desktop helper; the shared
service mode is opt-in through environment variables.

## Desktop (default)

```sh
node server.mjs
```

- nono calls the Unix socket `~/.local/state/nono-approver/approval.sock`
  (mode 0600, in a directory the sandbox cannot write):
  `{"type": "webhook", "url": "unix:///Users/me/.local/state/nono-approver/approval.sock"}`.
- The page runs on `http://127.0.0.1:7377` and needs the token printed at start.
- macOS shows a notification for each new request.
- Requests carry no client name; rules apply to everything.

## Shared service

One approver for an egress proxy (`nono proxy`) and many sandboxed containers
(`nono run`). Each client gets its own Unix socket, and the socket a request
arrives on is the client's identity:

```sh
NONO_APPROVER_SOCKETS=t3-code=/run/xe-approver/t3-code/approval.sock,xe-proxy=/run/xe-approver/xe-proxy/approval.sock
```

Share each socket's directory only with its own client, read-only (for
example a tmpfs-backed volume owned by the shared uid). nono uses
`"url": "unix:///run/xe-approver/approval.sock"`. A read-only mount also
satisfies nono's check that the sandbox cannot replace the socket.

Only clients listed in `NONO_APPROVER_PROXY_CLIENTS` may name the workload a
request came from (the `client` field the Agent54 nono fork adds to proxy
network requests) and report incoming requests (`POST /activity` on their
socket). Every other client is always itself, so one container cannot answer
for another.

Where sockets cannot be shared, a TCP webhook is available instead: each
client calls `http://approver:7378/hook/<client>/<secret>` with its own secret
(`NONO_APPROVER_WEBHOOK_LISTEN`, `NONO_APPROVER_CLIENTS`), and a wrong client
or secret gets `404`.

Run it with the image built from this repo's `Dockerfile`.

## Rules

- **Network rules** use nono's `allow_domain` / `deny_domain` host syntax:
  `api.github.com`, `*.github.com` (subdomains, not the apex), `jenkins.*.ci.example.com`
  (one label) or `*`. Deny wins over allow, as in nono.
  - They apply to all clients or to one client.
  - Patterns with `*` never cover loopback, private, CGNAT or link-local
    addresses; those need an exact rule.
  - Export a client's rules as a nono profile fragment
    (`{"network": {"allow_domain": [...], "deny_domain": [...]}}`) to merge
    into a desktop profile, or import one. Endpoint-scoped entries (URLs with
    paths, `endpoints`, `endpoint_policy`) are skipped on import.
- **Other "always" rules** (commands, files, sockets, endpoints) match the
  exact request, per client.
- Rules are stored in `$NONO_APPROVER_STATE_DIR/rules.json`. Files from 0.1
  are read and converted on the next save.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `NONO_APPROVER_STATE_DIR` | `~/.local/state/nono-approver` | Rules and the socket. |
| `NONO_APPROVER_SOCKET` | `<state>/approval.sock` | Desktop Unix socket webhook (requests may name their client); `off` disables it. |
| `NONO_APPROVER_SOCKETS` | none | `name=/path.sock,...`: one socket per client, identified by the socket. |
| `NONO_APPROVER_WEBHOOK_LISTEN` | off | `host:port` TCP webhook; needs `NONO_APPROVER_CLIENTS`. A hostname binds to the address it resolves to. |
| `NONO_APPROVER_CLIENTS` | none | `name:secret,...`; secrets need 16+ URL-safe characters. |
| `NONO_APPROVER_PROXY_CLIENTS` | none | Clients (socket or TCP) that may name the workload and report incoming requests. |
| `NONO_APPROVER_UI_LISTEN` | `127.0.0.1:7377` | Page address (`NONO_APPROVER_PORT` still sets the port). |
| `NONO_APPROVER_UI_AUTH` | `token` | `none` only behind a router that already controls access. |
| `NONO_APPROVER_TOKEN` | random | Fixed page token. |
| `NONO_APPROVER_PUBLIC_URL` | none | Origin the page is reached at through a router (`X-Forwarded-Host`/`-Proto` must match). |
| `NONO_APPROVER_DEFAULT` | `ask` | Unmatched requests: `ask`, `allow` or `deny` (reviews and restart offers always ask). |
| `NONO_APPROVER_DEFAULT_NETWORK` | `NONO_APPROVER_DEFAULT` | The same, for network requests. |
| `NONO_APPROVER_ALWAYS_REPLY` | `session` | What "always" rules send nono. `session` lets nono stop asking; `once` keeps it asking so edits and removals apply to the next request. |
| `NONO_APPROVER_REVIEW_PROFILE` | nono's choice | Profile denied-path grants are saved to, e.g. `{client}-approved`, so grants never touch a shared base profile. |
| `NONO_APPROVER_PATH_APPROVAL` | `on` | Offer "allow, then ask per path" (it saves to the proxy's own profile). |
| `NONO_APPROVER_NOTIFY` | `auto` | macOS notifications; `off` disables them. |

Without a token the page still refuses requests for other hosts, and changes
must be same-origin JSON. `GET /healthz` answers on the page and the TCP
webhook without authentication. Socket directories are created if missing and
sockets get mode 0600.

## Tests

```sh
npm test
```
