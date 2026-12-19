# Desktop readiness reporting

The server minimum is **1.0.16-beta**. Local tone and speech control and live
paging need desktop app **1.0.17-beta**. The optional `X-SLS-Live-Paging: 1`
header means the receiver is ready to play a live page. The fleet report
returns `live_paging_ready: true` only for an enabled enrollment with a matching
report in the last 45 seconds. It does not verify a listener heard the page.
See the [app guide](DESKTOP_APP_1.0.17-beta.md) for the complete exchange.

The existing Basic authentication, endpoint paths, payload schema 1 and SSE
protocol 2 remain unchanged. Compatible apps can attach these optional headers
to polling, streaming and acknowledgement requests:

```http
X-SLS-Client-Version: 1.2.3
X-SLS-Payload-Schema: 1
X-SLS-SSE-Protocol: 2
```

These values describe the installed app version and protocols the connection
uses. They are authenticated self-reports, not attestation. Do not send the
computer name, operating-system fingerprint or user identity in these fields.
The version is limited to 64 characters and protocol numbers to three digits.
Invalid metadata is ignored without blocking notification delivery.

Help & Diagnostics shows the current desktop app minimum and each client's
reported readiness. The server minimum is `1.0.16-beta`. Administrators can set
a higher `desktop_minimum_version` in General Settings. On upgrade, a blank,
missing or lower saved value uses the server minimum immediately. Reading
readiness leaves the protected configuration file untouched.

The administrator setting accepts `major.minor.patch` or an alpha, beta or rc
prerelease such as `1.2.3-beta.1`. Use canonical numeric components without
leading zeros. A desktop reporting `1.0.16-beta`, `1.0.16-rc.1` or `1.0.16`
meets the server minimum. A desktop reporting `1.0.15` or `1.0.16-alpha.1`
shows **Update required**. Build metadata in a client report has no effect on
precedence. Older clients can still authenticate, poll, stream and acknowledge
notifications. The client's Enabled control continues to govern revocation.

Metadata is bound to the configured client ID. Reusing a username for a different
client cannot inherit its version or advisory receipt state. Requests without
reporting headers preserve the same client's previous report, including its
original report time. Reports older than 24 hours are marked stale. Legacy apps
that have never reported remain unknown; the server does not infer a version
from successful authentication or receipt.

A Control API credential with unrestricted `read` or the `fleet_read` scope can fetch
`GET /api/sls-mass-notify/?resource=desktop_fleet`. The response adds `schema: 1`,
`generated_at`, `minimum_version` and a bounded `clients` list. Each row contains
configured identity, enabled state, authenticated last-seen information, advisory
receipt fields, `client_version`, `client_reported_at`, `payload_schema`,
`sse_protocol`, `connection` and `compatibility`.

Connection values are `disabled`, `never`, `clock_error`, `streaming`, `recent`
or `inactive`. Recent means authenticated activity within 90 seconds, which can
include diagnostics. Compatibility values are `not_reported`, `stale_report`,
`protocol_not_reported`, `unsupported_protocol`, `invalid_version`,
`upgrade_required` or `meets_minimum`.
Neither connection nor compatibility confirms receipt or human reading; the
existing exact-event acknowledgement ledger remains authoritative for app receipt.

PHP-FPM uses the existing authenticated JSON polling path instead of holding a
shared worker for each desktop stream. Stream requests return the existing
`stream_capacity_reached` response with `reason: php_fpm_worker_pool`, polling
instructions and `Retry-After`. Apache module PHP continues to support SSE.

## Transport negotiation

Start with `GET /api/sipnotify/desktop?last_event_id=` without `If-None-Match`
to establish a live-only cursor and read the transport preference. A normal
poll response has `transport: "json_poll"`, `cursor_parameter: "last_event_id"`
and `poll_interval_seconds: 5`, plus this additive object on PHP-FPM:

```json
{
  "transport_capabilities": {
    "preferred": "json_poll",
    "sse_available": false,
    "reason_code": "shared_php_fpm_pool",
    "sse_protocol": 2,
    "payload_schema": 1
  }
}
```

On Apache module PHP, the polling response still has `transport: "json_poll"`,
but advertises SSE for the next connection:

```json
{
  "transport_capabilities": {
    "preferred": "sse",
    "sse_available": true,
    "reason_code": "bounded_stream_slots",
    "sse_protocol": 2,
    "payload_schema": 1
  }
}
```

SSE availability describes the runtime; it does not reserve a stream slot.
Follow the polling preference without repeatedly attempting an FPM stream.
An FPM stream request returns HTTP 429, `Retry-After: 300`, the error
`stream_capacity_reached`, `reason: "php_fpm_worker_pool"` and a `fallback`
object with the polling transport, path, cursor parameter and five-second
interval. Slot exhaustion can omit `reason` and use `Retry-After: 15`.
A successful SSE handshake advertises `transport: "live_sse"`,
`protocol_version: 2` and `heartbeat_seconds: 15`.

The authenticated ETag fast path returns HTTP 200 with `unchanged: true` and
an empty event list. Save the latest ETag on each poll, even if the cursor stays
put. A changed ETag alone does not signal an announcement. The response can omit `transport_capabilities`, `source` and `client`.
Keep previously negotiated capabilities for that exact origin, account and
enrollment; absence does not mean SSE became available. Keep existing popups
and pending receipts. Process every new event and drain `has_more` pages using
the returned opaque `last_event_id`. A healthy polling connection is connected.

The additive `upgrade_required` boolean flags a missing, stale, invalid or below-minimum app version. It remains advisory. Protocol compatibility is reported separately, and version reporting never substitutes for authentication or a delivery receipt.
