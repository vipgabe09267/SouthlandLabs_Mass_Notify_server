# Desktop app 1.0.17-beta implementation guide

Use this guide with SLL Mass Notify Server **0.2.5-beta**. The server changes give a sender control over the local chime and speech for one announcement. They also let a paging group send the caller’s live voice to selected desktop enrollments.

The Windows implementation is a separate deliverable. Start from [desktop source 953e643](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_app/tree/953e643ab4e44025b94b2e6270cac31d40aa5120). Its `src/sll_version.py` says `1.0.16`. The server requires **1.0.17-beta or later** for a supported client. The 1.0.16 build should show **Update required**. A site can set a higher minimum. Existing clients can still receive and acknowledge alerts. A reported version alone never authorizes audio.

| Server and client | Expected behavior |
| --- | --- |
| Older server, new app | Keep existing local sound and speech preferences when the new fields are absent. Hide or explain unavailable live paging. |
| 0.2.5-beta, 1.0.16 app | **Update required.** The existing `beep` field controls the chime. The app still makes its own speech decision. It receives no page audio. |
| 0.2.5-beta, 1.0.17-beta app | Respect the announcement mode and local preferences. A separately enabled listener can play live pages. |

**Roll out the app before relying on a silent announcement.** Earlier apps with speech enabled may still read it. A desktop receipt confirms software delivery only. It cannot confirm audio playback or human safety.

## Work in the desktop repository

| File under `src/` | Change or behavior to retain |
| --- | --- |
| `sll_version.py` | Set `VERSION` to `1.0.17-beta`. Follow the existing numeric Windows version and prerelease conventions. Verify the app, installer, updater, displayed version and request headers agree. |
| `sll_protocol.py` | Parse the optional sound request without breaking legacy events. Validate live snapshots and chunks separately from notifications. Retain event limits, deadline rules and profile identity. |
| `sll_mass_notify.py` | Update `desktop_client_headers`, `EndpointTransportWorker`, the poll and SSE branches, `AlertData`, settings, profile changes, previews and Health. Send playback work to a worker. Keep the Tk and network threads responsive. |
| `sll_speech.py` and `sll_presentation.py` | Carry the mode from normalization through queuing and cancellation. Apply both switches at the final sound and speech gates. Use the exact spoken message once. |
| `sll_audio.py`, `sll_playback.py` | Reuse output-device handling. Add a bounded, cancelable mono PCM output path. Keep the chime, preview and Piper behaviors independent. |
| `sll_store.py` | Preserve delivery deduplication, pending acknowledgments and incident retries. Keep page buffers and byte offsets in memory. |
| `sll_incidents.py`, `sll_voices.py` | Preserve reviewed language variants, voice selection and explicit human responses. |
| `sll_system_events.py`, `sll_tray.py`, `sll_diagnostics.py` | Stop playback on sleep or exit. Show listener state and errors without recording content. |
| `sll_install_windows.py`, `sll_install_safety.py`, `sll_updates.py` | Migrate in place, preserve existing preferences, and verify the packaged app in a private Windows session. |

Keep the new page worker separate from the notification inbox. Use an explicit profile generation or cancellation token. A response that returns after an account change must never play in its replacement profile.

## Connect and identify the receiver

Use the saved **HTTPS web origin**, including any explicitly configured port. The SIP registration hostname can be different. Append the paths below to the web origin. No dashboard session, control key, phone credential, panic identity or operator sign-in is needed. Each desktop uses its own enabled enrollment with HTTP Basic authentication over verified TLS.

```http
GET /api/sipnotify/desktop?last_event_id=&limit=25 HTTP/1.1
Host: pbx.example.test
Accept: application/json
Authorization: Basic <desktop-credentials>
X-SLS-Client-Version: 1.0.17-beta
X-SLS-Payload-Schema: 1
X-SLS-SSE-Protocol: 2
X-SLS-Live-Paging: 1
```

Always send the three version headers. **Only send `X-SLS-Live-Paging: 1` when the user has enabled this profile as a listener, monitoring is active, and playback is available.** Keep it consistent across feed, stream, page, receipt and incident traffic. A request that reports the version without the capability can replace the previous report. A saved-connection test must never register an inactive profile as listening. Browser display clients have their own policy and cannot use this listener path.

When the user turns listening off, stop output, cancel page requests, close the old stream and reconnect with the version headers and no paging header. A fresh ordinary poll updates the server. The server admits a page only if at least one selected enrollment reported the capability within 45 seconds. Stream heartbeats renew presence. A sleeping or suddenly disconnected app may still appear available briefly.

Scope all state by scheme, normalized hostname, effective port, username and original enrollment ID. Keep the existing `profile_namespace` behavior. Changing the web origin clears the password control. Keep the configured origin for all requests. Never use a response’s display name, `source`, redirect target or arbitrary link to select the destination for credentials.

## Normal notification delivery

All paths below use `/api/sipnotify/desktop` as the base. Retain payload schema **1** and SSE protocol **2**. The live audio feature has a separate protocol number.

| Method and suffix | Contract |
| --- | --- |
| `GET` base | Authenticated poll and initial live baseline. Use `last_event_id` and `limit` (1–100, default 25). |
| `GET /stream` | SSE with `Accept: text/event-stream`. Use `Last-Event-ID` while continuing a connected session. |
| `POST /ack` | Application receipt for one exact publication. |
| `GET /media?event_id=…` | Optional image attached to that event, subject to the authenticated media rules below. |
| `GET /incident?incident_id=…` | Authorized participant projection. Viewing is read-only. |
| `POST /incident/respond` | Explicit participant response or deliberate retry. |
| `GET /page?page_id=…&offset=…` | Short authenticated PCM read for an opted-in listener. |

1. Start with the authenticated poll, an empty cursor and no `If-None-Match`. Capture `client.client_id`, display name, capabilities and server cursor. The startup snapshot establishes a baseline. Do not display or acknowledge historical items as new alerts.
2. Follow `transport_capabilities.preferred` and `sse_available`. A healthy polling profile counts as connected. The normal interval is `poll_interval_seconds`, typically five seconds. The one-second live audio interval applies only to an active page.
3. In continuous polling process `events` once in order. Do not display `latest` a second time. Follow `last_event_id` through all `has_more` pages. Treat IDs as opaque UTF-8 values, including `@sls:empty`. URL-encode exactly once. Preserve the cursor when retrying a smaller batch. Handle `cursor_gap` and `window_truncated` explicitly without inventing receipt records.
4. Keep the latest ETag per profile and cursor, including on unchanged polls. Clear it when absent. A different tag alone does not signal a new event. An unchanged authenticated result is **HTTP 200**, `unchanged: true` and an empty event page. Keep earlier client and transport details when they are omitted. **Process `live_paging` even on this response.** A new page needs no change in the announcement feed.
5. For SSE, wait for `authenticated` with `ok: true`, `protocol_version: 2`, `transport: "live_sse"` and the expected enrollment. Keep the baseline ID. Heartbeats arrive about every 15 seconds. Handle `notification`, `cursor_reset`, `revoked` and `reconnect`. The server bounds stream sessions to 300 seconds. Planned renewals retain the cursor. A real disconnection or sleep starts a fresh live baseline. Honor server retry delays and the saved reconnect setting.
6. `live_paging` is a state snapshot. It has **no SSE id line**. SSE parsing can retain an earlier event ID. Never use that inherited value for page audio, cursor advancement, quarantine or receipt. Handle the new frame before the normal notification branch.
7. Respect `Retry-After` and server backoff. A stream-capacity 429 can supply a JSON polling fallback, including on PHP-FPM. Keep ordinary delivery available during paging failures. Stop protected playback when credentials are rejected, an enrollment is revoked or its identity changes.

Keep the existing limits of 1 MiB per poll, 512 KiB per SSE event and line, and 2,048 UTF-8 bytes per event ID. Reject inconsistent IDs and control characters. The app can retry a large poll with a smaller limit. Keep bounded quarantine and recovery when one record is unreadable. Never acknowledge data under a guessed event ID.

## Announcement audio

The sender chooses `audio_mode` in the dashboard, schedule, incident or authorized announcement API request. The server resolves the recipients and publishes `desktop_audio` **on the event**, alongside `message` and `beep`. The app does not send this object back. The app needs no Control API access.

```json
{
  "schema_version": 1,
  "id": "fixture-17",
  "kind": "announcement",
  "title": "Building drill",
  "message": "Use the north exit.\nSent by: Facilities",
  "sender": "Facilities",
  "is_test": true,
  "beep": "yes",
  "desktop_audio": {
    "schema": 1,
    "mode": "tones_tts",
    "tone": true,
    "tts": true,
    "speech_text": "Use the north exit."
  }
}
```

This excerpt omits normal routing and timestamps. Keep the existing delivery checks before rendering it.

| `mode` | `tone` | `tts` | `speech_text` | Expected output with local sound and speech on |
| --- | --- | --- | --- | --- |
| `none` | false | false | empty | Visual only |
| `tones` | true | false | empty | Selected local chime once |
| `tts` | false | true | message | Local Piper voice once |
| `tones_tts` | true | true | message | Local chime followed by speech |

A requested sound must also be permitted locally. A sender cannot override mute, the disabled chime, an unavailable output device or disabled speech. Keep chime and speech independent. For example, `tones_tts` with speech disabled still plays the chime. With both disabled it remains visual. A test event uses the same gates and remains clearly labeled.

- Parse only an object with integer `schema: 1`, a known mode, strict JSON booleans matching the table, and a string `speech_text`. Require nonblank speech for a speaking mode and an empty string otherwise. Ignore unrelated new fields. If the object is present but invalid, retain the valid visual event and normal software receipt, suppress its sound, and count a diagnostic without the body.
- If `desktop_audio` is **absent**, preserve 1.0.16 behavior. `wants_beep` handles legacy yes/no and Boolean flags. Keep the existing local speech path for older servers, weather and other producers. A false `beep` alone does not disable legacy speech.
- For a valid object, use **only `speech_text`** as the spoken body. The PBX removes its exact appended sender credit. Do not prepend the title, a generic “Announcement”, or the sender. Do not join `message`, `text`, `description`, `body` or XML. They can contain the same text. Preserve the explicit test warning once, including the existing drill label when present.
- Keep existing plain-text sanitation, size and duration bounds. Prepare speech during the tone and wait for output completion. The selected phone WAV, opening/closing sequence, server voice path and PBX volume are phone settings. No WAV, markup, remote model or synthesized audio URL is needed for desktop announcements.
- In `sll_speech.py` the existing `speech_enabled=True` override is used by local voice preview. Never use that override to force speech on an incoming alert. Allow a false request to veto speech. For an allowed request, continue checking the local preference while queued and during playback. Apply the same sound gate in both presentation and queued audio paths.
- For translated incidents use the published wording and an installed matching language voice where available. Preserve the preferred voice when a match is unavailable. Never translate text or fetch a model in response to a notification.

## Live paging protocol 1

A PBX administrator creates an independent dial-in paging group, chooses specific enabled desktop enrollments, and saves and applies the configuration. A group can have desktop listeners alone or both phones and desktops. Legacy linked groups do not automatically gain listeners. The existing authorized caller, menu, PIN, IVR and ready-tone checks still run on the server. A desktop is a one-way listener. It never opens a microphone, dials the PBX, registers a SIP account or sends DTMF.

### Discovery

An opted-in poll contains `live_paging`. For SSE the value of that field is the entire `data` object in an `event: live_paging` frame at connection and when state changes. Here is a poll excerpt.

```json
{
  "live_paging": {
    "protocol": 1,
    "chunk_path": "/api/sipnotify/desktop/page",
    "encoding": "pcm_s16le",
    "sample_rate_hz": 16000,
    "channels": 1,
    "poll_interval_ms": 1000,
    "window_seconds": 8,
    "pages": [
      {
        "page_id": "0123456789abcdef0123456789abcdef",
        "title": "Front office",
        "message": "Live page in progress.",
        "started_at": "2026-12-16T18:00:00+00:00",
        "expires_at": "2026-12-16T18:05:12+00:00",
        "ended": false
      }
    ]
  }
}
```

A selected listener sees a page only once audio exists. The page title is the group name and the message is the saved display text. Use both as plain text. Do not synthesize this message over the caller. An empty `pages` list means there is no current page for this enrollment. An older server can omit the whole field. Clear obsolete playback on removal, loss of authorization or expiry.

- Validate protocol, fixed path, encoding, mono channel count and rate before starting. Treat page IDs as exactly 32 lowercase hex characters. Accept only timezone-aware dates. Use both server expiry and local monotonic deadlines. Refresh the deadline when the server reports an earlier end.
- The server can expose a just-ended page for up to 12 seconds. A short page can start and finish between two polls. A continuously connected listener should fetch that final chunk even if its first discovery says `ended: true`. After a real disconnection, baseline ended pages as already seen. Join a still-running page at the recent window.
- Use one active audio worker per listener. Never mix two voices. A new active page takes precedence over a completed page’s tail. If several profiles are enabled, label the source and define a deterministic local rule for competing live pages. Keep only recent unexpired data. Never queue a replay of an old live page behind other work.
- The server can support up to four concurrent captures for disjoint audiences, subject to available space. It does not admit a second simultaneous capture for an overlapping listener. Phone-only groups do not depend on a listening desktop. A desktop-only call has no audio recipient if none of the chosen desktops has recently opted in.

### Fetch and play

With the same credentials, origin and capability headers, issue the following request. Supply both query fields and no cache-buster.

```http
GET /api/sipnotify/desktop/page?page_id=0123456789abcdef0123456789abcdef&offset=0 HTTP/1.1
Host: pbx.example.test
Accept: application/json
Authorization: Basic <desktop-credentials>
X-SLS-Client-Version: 1.0.17-beta
X-SLS-Payload-Schema: 1
X-SLS-SSE-Protocol: 2
X-SLS-Live-Paging: 1
```

This minimal response contains two silent samples.

```json
{
  "ok": true,
  "page_id": "0123456789abcdef0123456789abcdef",
  "offset": 0,
  "next_offset": 4,
  "discontinuity": false,
  "ended": false,
  "pcm_base64": "AAAAAA=="
}
```

1. Start at byte offset `0`. Use decimal digits, no padding, no sign. Keep one outstanding read per page. Continue on the same `page_id` with the returned `next_offset`. A repeated snapshot of the same page must not reset the offset.
2. Bound the JSON response to 512 KiB. Validate exact page ID, `ok: true`, strictly Boolean flags and nonnegative even integer offsets. Reject booleans masquerading as integers. Reject a backwards offset, a jump without `discontinuity`, invalid base64, an odd number of bytes or any mismatch between decoded length and `next_offset - offset`. Never execute a supplied command or follow a replacement URL.
3. The bytes are **raw signed 16-bit little-endian PCM, mono, 16,000 samples per second**. Each second is 32,000 bytes. There is no WAV header. A response contains at most 256,000 decoded bytes or 341,336 base64 characters. The server limits a slow reader to eight seconds of recent sound. On a forward jump with `discontinuity: true`, drop stale queued samples and resume at the returned `offset`.
4. Queue valid samples once. Use a small bounded buffer and a streaming output device. Starting a new sound player for every chunk will introduce gaps. The producer can flush in blocks of about one second. Both an empty chunk and a short chunk with `ended: false` are valid. Wait about `poll_interval_ms` between reads, without a tight retry loop. Keep audio fetching separate from SSE and normal poll cadence.
5. Process the bytes in a chunk **before** acting on `ended: true`. Drain the final samples once, stop the worker and remember the finished ID in memory through the tail. Discovery’s `ended` flag describes capture. The chunk’s `ended` flag describes when the reader can finish. The last bytes can arrive during monitor shutdown.
6. A 404 means the page is unavailable to this enrollment. Cancel outstanding playback and drop buffered data. Treat a 400 as a capability or request error, stop on 401/403 or revocation, and back off on 429/503 only while the page remains current. After a timeout, retry the same uncommitted offset while the profile and page are current. Never slow ordinary receipts to recover audio.
7. Stop immediately on disable, mute, removal of the listener, changed profile, sleep, expiry, user stop or exit. Discard buffered samples. Mark a deliberately stopped page as suppressed through expiry so the next snapshot cannot restart it. Avoid audio logs, temporary WAV files, saved page bodies or History playback.
8. Page IDs never enter the event cursor, `/ack` endpoint, incident response queue or notification history. A successful audio read confirms transport only. Phone voicemail remains a separate PBX policy.

Recommended UI changes are a per-profile **Listen to live pages** control, off until enabled, and an explicit **Stop this page** action. Explain that live voice and automatic reading are independent. Keep the user’s global mute authoritative. In Health show the PBX name, listener readiness, last stream/poll activity and a short reason for any playback failure. Never claim “heard” merely because audio bytes arrived.

### Existing delivery features to retain

**Presentation and expiry.** Keep the existing always-on-top window within the monitor work area at 100–200% scaling. Retain readable contrast, keyboard navigation, source label, sender, full heading, details, weather area, instructions and visible test labeling. Standard notifications show text. Colored announcements and weather images retain written details and a text fallback. Preserve urgent priority for critical and warning incidents even when the enclosing announcement is advisory. Keep the earliest applicable absolute expiry and the ten-minute announcement limit. Weather retains its own published deadline. A persistent popup’s “I have read this alert” is a local action. Dismiss, expiry and local read status have no effect on an incident’s state.

**Receipt.** After accepting a routed event in the existing durable inbox, POST JSON such as `{"event_id":"fixture-17"}` to `/ack`. Require `ok: true` and the matching exact ID. Keep the 4,096-byte request limit, bounded retry queue, terminal rejection status in Health and enrollment-specific deduplication. A missing image, muted sound or failed local speech cannot invalidate receipt of an otherwise valid text notification. Never fabricate a response on a person’s behalf.

**Incidents and drills.** Preserve `incident.schema`, `incident_id`, `sequence`, `kind`, `severity`, `is_test` and the optional locale. Initial messages, updates, escalations and all-clears are independent publications. Keep previous messages visible in History. Read current participant details before offering a new response. Validate the returned identity and drill status. Show authorized updates newest first. Retain the History filter for unconfirmed responses. The server can show an operator-marked missing status. It is not a selectable desktop response.

```json
{
  "incident_id": "inc_0123456789abcdef0123456789abcdef",
  "request_id": "fedcba9876543210fedcba9876543210",
  "response": "safe",
  "note": "At the assembly point."
}
```

Send `application/json` to `/incident/respond` only after the person chooses `received`, `safe` or `needs_assistance`. Generate a fresh 32-hex request ID for a new decision. Save the request before network I/O. Protect the optional note of up to 500 characters with user-scoped DPAPI. Confirm the returned response and exact note, then clear the pending note. A deliberate retry must use the same ID, choice and note. No background retries for human safety responses.

**Images.** Preserve the separate per-profile Labs switch for authenticated media, initially off. Only attach desktop Basic credentials for an exact same-origin HTTPS `/api/sipnotify/desktop/media` request with `image_authentication: "desktop_basic"` and the matching event ID. Block authenticated redirects. Ordinary images never receive Basic credentials. Retain 5 MiB and decoded-image bounds for PNG, JPEG, GIF and WebP. An invalid or missing image must leave the written fallback and receipt intact.

**Local sound and speech.** Preserve sound import, chime selection, Play sound, Test voice and Local preview. Test voice speaks a local sample without chiming. Existing Piper runs locally with a warm worker, a 2,000-character text limit and a two-minute audio limit. Wait for Windows device completion. Support cancellation on dismissal, expiry, sleep, exit or higher priority. Retain included Lessac low and optional Amy low, Lessac medium, Ryan low, Siwis medium, Thorsten low, Faber medium and Davefx medium. Preserve cancellable, pinned voice downloads, fallback to the installed default and existing model notices. Never attach PBX credentials or notification text to a download.

**Windows lifecycle.** Keep up to three enabled or disabled PBX profiles, saved-profile connection tests, monitoring, startup choices, tray controls, single-instance behavior, network recovery and the 90-second startup/recovery grace for routine connection errors. Keep searchable paginated History accessible from notifications, Settings and the tray, local read markers, saved filters where supported, Health and receipt counts. Keep diagnostic exports free of credentials, hostnames, usernames, bodies, notes, page IDs and raw audio.

**Upgrade.** Preserve `%APPDATA%\SouthlandServers\SLS_Mass_Notify\`, `%LOCALAPPDATA%\SouthlandServers\SLS_Mass_Notify\voices\`, Windows Credential Manager targets and the user-scoped DPAPI fallback. Preserve the existing History retention default, saved connections, imported sounds, downloaded voices, startup choice and opt-in update setting. Use the existing owned-file installation manifest and interruption journal. Keep update metadata, size, digest and cached-installer checks. Upgrade older branded installations without duplicating shortcuts. Keep existing per-user data on uninstall.

## Verification plan for the app agent

Use isolated fixtures and a private Windows desktop. The following are acceptance criteria for the **future client**, including cases that a server test cannot prove.

| Exercise | Acceptance criteria |
| --- | --- |
| Four modes × four local preference combinations | Exactly one visual and receipt. Observe actual chime and speech counts. Test both text and colored messages, an appended sender credit, explicit tests, translated incidents and scheduled sends. |
| Legacy events | A 0.2.4-beta feed, weather with nullable fields, missing `desktop_audio` and missing page capability keep their earlier behavior. An invalid audio extension leaves a valid visual usable. |
| Delivery continuity | Compare poll, unchanged ETag, SSE, slow stream, reconnect, capacity fallback and expired cursor. A page-only change reaches listeners even when the event cursor never changes. |
| Live samples | Exercise a short page that ends before the first poll, an empty middle chunk, a nonempty final chunk, a slow listener, duplicate metadata and an eight-second jump. Compare input and played samples. No ready tone, PIN, menu prompt, duplicate word, clipped first syllable or replay after stop. |
| Listener policy | Selected and unselected profiles, disabled enrollment, same username re-enrolled with a new ID, removed group, muted output, hardware disconnect and old app. A selected desktop can hear the caller. A phone still receives the mixed page if the app is absent. |
| Concurrent work | Continue receiving and acknowledging announcements while the page plays. Try two PBXs, an active page during a critical incident, cancellation, network change, app shutdown and a profile switch during a read. Check bounded queue depth, handles and process memory. |
| Human responses | Confirm safe, received and assistance with and without a note. Disconnect after submission and retry deliberately. Verify request ID reuse, note protection, participant isolation and no automatic safety reply. |
| Native UI | Exercise Settings tabs, live toggle, Stop, Health, tray, keyboard, long translations, 100–200% scaling, multiple monitors, previews, missing voices and diagnostic export. Inspect the monitor’s real playback device. |
| Upgrade and recovery | Upgrade an existing 1.0.16 profile with History, saved connections, custom chime, voices and pending receipts. Check interrupted upgrade recovery, uninstall retention and a clean install. Listener consent must never be inferred from the old speech setting. |

Run the desktop repository’s existing build and isolated checks on Windows x64 with the pinned Python and compiler toolchain. Use the project’s normal build environment and confirm the bundled version rather than relying on a source-only run.

```powershell
python tools/prepare_workspace_python.py
.\build-installer.ps1 -Clean -Headless -PythonExecutable "$PWD\.tools\python-3.14.10\python.exe"
.\.venv-build\Scripts\python.exe -m unittest discover -v
.\.venv-build\Scripts\python.exe tools/run_isolated_desktop_checks.py --application "dist/SLL_Mass_Notify/SLL_Mass_Notify.exe"
```

Extend `tests/test_sll_live_polling.py`, `test_sll_live_delivery.py`, `test_sll_speech.py`, `test_sll_presentation.py`, `test_sll_playback.py` and `test_sll_transport_deadlines.py`. Add versioned fixture tests for the new audio object and a fake streaming PCM sink. Retain existing 0.2.4 contract tests.

In the server repository, the most useful reference fixtures are `tools/test_desktop_payload.py`, `tools/test_desktop_paging.php`, `tools/test_desktop_paging_http.py`, `tools/test_desktop_paging_ui.py`, `tools/test_live_paging_asterisk.py` and `tools/test_public_api_schemas.py`. The HTTP test uses a private Apache instance and a synthetic enrollment. The Asterisk test uses private channels and synthetic tones. Use `tools/run_isolated_tests.sh` for the server fixtures.

Compare against [OpenAPI](openapi.json), the [notification schema](schemas/notification.schema.json), [desktop readiness](DESKTOP_READINESS.md), [paging](PAGING.md), [Control API](CONTROL_API.md) and [incidents](INCIDENT_API.md). Record the two commit IDs, Windows version, playback hardware, test results and any unresolved cases before signing a client build. No live alert is needed to run these checks.
