# Triggers and actions — Labs

Trigger replay history is durable. `automations/worker-state.json` and its private
`.automations-required` parent marker must be kept together. Missing established
history blocks activation; restoring an empty file is not a repair. Valid older
journals are enrolled before effects without changing their saved events or mutex
inode. Interrupted first initialization resumes only from its exact empty intent.
Native backups preserve passive trigger evidence and the loss marker; they do not
restart archived events. Review retained recovery evidence before recommissioning
a lost journal.

**Mass Notify → Triggers and Actions** connects an explicitly enrolled source to
a saved incident template and/or a reviewed device/script action. Configuration,
enrollment secrets, routing and script approvals live in the central `.config`.
New entries start disabled. Apply Config activates enabled entries.
Use Incidents and Drills to prepare the message and audience. Alongside phones,
desktops, external calls, email, SMS and webhooks, a template can include
configured browser and connector destinations.

Check the routing summary before enabling a trigger. Bind each template field to
fixed text or one source value. Each value must fit 120 characters. Use
`@location` with an assigned location and `@caller` with phone activation
or emergency-call observation. A signed API request has no phone caller.
Changing the source type retires the previous enrollment when you apply the
change. Save the new secret when it appears. It cannot be displayed again.

Trigger history shows the initial incident result and separate action outcomes.
An incident awaiting approval can have device actions that already ran.
Check the incident's delivery report before retrying.

Up to 100 triggers and 50 actions are supported, with at most ten actions per
trigger. The durable journal admits at most 500 events and preserves cancellation,
expiry, revocation and uncertain outcomes. Every input carries an explicit test
flag and a stable identifier. Source, routing or device changes invalidate queued
work; automatic processing never silently replays an uncertain command.

## Panic sources

Assign a saved location, message/template and permitted actions. Enrollment
generates a per-source secret, shown once. Rotating enrollment revokes the old
secret. The HTTP protocol requires a deliberate confirmation: request a
challenge, review its trigger/location, wait at least two seconds, then activate
within its 60-second validity. A replay of the same accepted request returns the
same event without repeating the action.

For a phone shortcut, choose an unused internal extension, list the authorized
PJSIP callers and set the confirmation prompt. Apply Config prepares the audio.
After the PBX answers, press **1** during or after the prompt to activate the
configured recipients and actions. To check the route without sending, hang
up before pressing 1. A different key or no response cancels the request.

Once you hear that the alert is queued, you can hang up. Ending the call
during that acknowledgment keeps the accepted alert in the queue. The PBX
limits this final prompt to six seconds and requests normal call clearing.
The worker waits one second before dispatch to let the phone return to idle.

If the same phone should receive the page, open **Triggers and Actions**,
choose **Open incident delivery details** and expand the announcement.
**Queued** records submission to Asterisk. **Busy · no answer** means that
contact did not take the page. Other phones and channels may have received
the alert. Check their results before you consider a new activation.
**Answered** does not establish that anyone heard the full message.

The first spoken incident uses the saved title and message. A drill starts
with its test warning. Updates and all-clears speak the new message.
See [Paging](PAGING.md) for the separate group paging and PIN rules.
An internal shortcut does not enable outside callers or a desktop panic button.

## Signed sensor and panic HTTP contract

Endpoint: `POST /api/sls-mass-notify/trigger.php?rule_id=trg_<24 hex digits>`.
It requires verified HTTPS and `Content-Type: application/json`. Requests are
bounded to 16 KiB. Do not put the enrollment secret in the URL or Basic auth.

Set `X-SLS-Timestamp` to the current ten-digit Unix timestamp and
`X-SLS-Signature` to lowercase hexadecimal HMAC-SHA256. The signed bytes are:

```text
rule_id + "." + timestamp + "." + exact_raw_JSON_body
```

Use the enrollment secret's literal 64-character hexadecimal string as the HMAC
key. The request clock must be within 60 seconds. JSON fields for a sensor are:

```json
{"operation":"activate","request_id":"device-event-0001","sent_at":1800000000,"expires_at":1800000300,"event":"door","message":"Reviewed sensor detail","is_test":false}
```

Replace the example timestamps and event name. The event must exactly match the
saved rule; the receiver cannot select recipients, paths or commands. Panic first
sends `{"operation":"challenge","request_id":"<32 hex digits>"}`. Activation
sends `operation: "activate"` plus the event fields and returned `confirmation`.
The response contains `ok: true` with a `challenge`, or the stable `event_id` and current `state`. Keep the accepted
request identifier across retries. `429` reports cooldown; `503` means completion
could not be confirmed, so inspect history before any new activation.

## Emergency-call observation

Choose exact internal PJSIP caller extensions, exact dialled numbers, a saved
location and responder template. No emergency number, route or audience is
assumed. The existing AMI phone-event collector passively observes matching call
events and never changes, delays or originates the emergency call. It rejects
unrelated/external caller evidence and deduplicates each correlated call. This
needs acceptance with the deployment's actual trunk/dialplan; fixtures are not
a real emergency-call test.

## CAP feeds

Configure a trusted public HTTPS URL, exact CAP sender and exact event name.
Select a language tag such as `en`, `en-US` or `es`. Matching source text includes
the headline, description, instructions and affected areas. SLL does not
translate it. Complete context is limited to 3,000 characters and rejects
oversized text rather than truncating it. A reviewed incident template still
enforces its title, field and 500-character message bounds; long descriptions
need a suitable reviewed template or source action.
The parser accepts CAP 1.2 XML or an Atom feed with inline CAP records, at most
50 alerts and 1 MiB. Linked-only entries require a direct CAP URL. External
entities, document types, redirects, private destinations, mismatched sender,
unsupported scope, stale and expired alerts are rejected. Minute polling uses
a 300–600 second configured freshness window. Test/Exercise events require the
explicit Allow test events setting. Update/Cancel must reference earlier records
from the same sender. A poll applies cancellations and processes revisions in
source time order before workers can claim new events. A cancellation blocks
pending work and preserves evidence. It cannot recall a delivered alert.
If one parsed message fails template validation, source health reports the
failure and valid cancellations in the same poll still take effect.

## BrightSign and PATLITE

BrightSign UDP sends an exact, saved presentation event to a private unicast IPv4
player and configured port. Configure the matching UDP input/event and display
content in its presentation. Submission is not proof of player receipt.

PATLITE NHV uses `/api/control` over configured HTTP or verified HTTPS, with an
explicit clear command or five LED digits (`0` off, `1` steady, `2` flashing).
Configure the tower's supported API and private unicast address. Redirects are
refused. HTTP 200 confirms endpoint acceptance, not physical light operation.
Adapters do not discover devices, upload presentations or assume compatibility
with other models. Physical devices remain Labs until tested.

## Approved scripts

Select an absolute `.sh` or `.js` file and explicitly approve its current SHA-256.
The file and every parent must be root-owned, unwritable by group/others, without
symbolic links; the file must be a single-link regular file of at most 256 KiB.
Scripts run as the PBX runtime account, never root, using fixed `/bin/bash` or
`/usr/bin/node`. Standard input carries UTF-8 event JSON up to 16 KiB.
The event excludes configured secrets. Execution uses sealed reviewed bytes,
`no_new_privs`, resource and output limits and a ten-second deadline.
Changing the path, file contents or execution mode requires fresh approval.

**Restricted** uses bubblewrap with user namespaces to isolate the filesystem
and network. If isolation is unavailable the action fails. **Trusted** allows
the script to use the PBX runtime account's permissions. Approve only reviewed
administrator code in either mode.
