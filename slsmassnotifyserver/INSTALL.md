# Installation Notes

Use the [0.2.5-beta installation or upgrade command](README.md#install-or-update) for your PBX. Back up an existing system before upgrading.

## Administration modes

Choose an interface during installation or upgrade. For an unattended install, put the option after any deployment profile. Unattended upgrades keep the previous selection, including dedicated-only installations. Older installations with no selection use FreePBX.

| Installer choice | What you get | Command option |
| --- | --- | --- |
| FreePBX | Native SLL pages and the Announcements widget on the FreePBX home page | `--admin-ui freepbx` |
| Dedicated | SLL settings and announcements at `/sll-admin` with the FreePBX Dashboard widget hidden | `--admin-ui dedicated` |
| Both | FreePBX with the Announcements widget in its saved position, plus `/sll-admin` | `--admin-ui both` |

To restore the home page widget on a dedicated installation, select **Both** during an upgrade. The two interfaces share the same settings and history.

**FreePBX** and **Both** require Framework **17.0.35** with Dashboard **17.0.5**. All choices require Framework 17.0.35 or newer on the 17 series, Core 17.0.19 or newer, Dashboard 17.0.5 or newer, Backup 17.0.13 or newer and Recordings 17.0.6 or newer. If a newer pair meets the common requirements, use **Dedicated**. The installer also offers directions to review updates in **Admin → Module Admin**. Preserve site-specific overlays.

The separate page in **Dedicated** and **Both** opens at `https://<PBX-address>[:port]/sll-admin` on the existing admin listener. It requires a qualified HTTPS virtual host and FreePBX database or User Manager sign-in. Each section uses its native FreePBX authorization, SLL role and form security token. On a phone, use **Sections** to switch pages. Keyboard users can skip directly to the selected page. The **FreePBX** link in the header supports sites that require top-level sign-in or disallow embedded admin pages. Operator accounts continue to use `/mass-notify/`.

### Manage the dedicated page

Open **Mass Notify → General Settings → Administration** in any mode to see which interface is installed and check Dashboard compatibility. Bookmark `/admin/config.php?display=slsmassnotifyserver_other#settings-administration` on your FreePBX HTTPS site so you can resume access if the dedicated page is paused.

1. Choose **Check page** to verify the page or its paused state through the current HTTPS site. Then choose **Open /sll-admin**. Use **Manage page** to return to Administration. **Sign out** calls the FreePBX logout control for this browser. On a phone, use the exit icon. If you use an additional sign-in service, follow its sign-out procedure as well.
2. A full FreePBX administrator can select a start page and change **Page access**. Select **Save page settings**. Other General Settings stay unchanged. Direct section links still open the requested section with the usual permissions.
3. **Pause access** stops new visits, including bookmarked section links. Existing FreePBX sessions stay signed in. Use the direct FreePBX link above to select **Allow FreePBX sign-in** and save. To revoke a person's access, change their FreePBX permissions and SLL role.
4. Expand **Change installation mode** to preview the upgrade command and its effect. Only running the signed installer as root changes Apache or the Dashboard integration. Use the [checksum-verified bootstrap](README.md#install-or-update) with the selected option.

The default archive excludes the optional HTML page. With Dedicated or Both, the installer reuses the exact matching installed page or downloads `sll-admin.html` from the same release. Offline, keep that file beside the TGZ or point `SLS_MASS_NOTIFY_ADMIN_UI_ASSET` at the matching file. The publisher-signed installer and module pin its hash. A missing or mismatched view stops installation before activation. FreePBX-only installs skip this download. A switch back to FreePBX removes the managed route and verified page. Page preferences are retained for a later reinstall.

### Hostnames and backups

Use the same HTTPS site and port for FreePBX and `/sll-admin`. Under **General Settings → Phones and address**, choose **Edit hostname and ports**. Enter the HTTPS hostname your desktop app uses, without the scheme or a path. Check the preview, then submit and apply the settings. The browser address never overwrites this value.

For example, if the desktop app connects to `https://fpbx.example.org` and phones register at `pbx.example.org`, enter `fpbx.example.org`. SLL uses that host for desktop connections, API links and phone images. SIP registration, DNS and certificates are managed separately.

[FreePBX Backup](docs/RECOVERY.md) saves the dedicated page preferences. Restore keeps the installation mode on the destination PBX and leaves a paused page closed. The configuration-only export leaves these page preferences out.

## Requirements

- FreePBX 17
- Debian 12
- Asterisk with PJSIP endpoints
- FreePBX Framework, Dashboard, Backup & Restore, and System Recordings modules. The release installer installs a missing dependency or enables an installed disabled dependency; it does not silently upgrade an already installed core module.
- Active Apache and cron services, with Apache rewrite and authorization-header support
- Canonical `/usr/bin/php` CLI plus PHP OpenSSL, Sodium, mbstring, POSIX, cURL and PDO SQLite support for encrypted desktop credentials, scheduling, account lookup, bounded alert-text handling and durable SMS receipts
- Python 3 with `venv` and `pip`
- `curl`, `wget`, CA certificates, GnuPG, OpenSSL 3, `logrotate`, and `tar`
- Piper TTS runtime. The installer creates the root-owned `/usr/local/bin/sls_mass_notify/piper/venv`, exposes it at the compatibility path `/var/lib/asterisk/SLS_Mass_Notifications_Plugin/piper/venv`, installs the versioned `piper-requirements.txt` dependency set and pinned packaging tools, and downloads checksum-verified voices to the module data folder.
- SoX/soxi for audio conversion and normalization
- ImageMagick and DejaVu fonts for validated phone alert images
- cron plus `flock`, `timeout`, `readlink`, and `runuser`

Runtime audio also needs free `/tmp` space independently of installer scratch. With the default speech reserve, allow at least about 221 MiB free for one renderer (Lite), or 499 MiB for four. Custom reserve settings require more. An undersized or inaccessible runtime mount is rejected before mutation; see [resource requirements](docs/RESOURCES.md#runtime-audio-temporary-space).

The installer detects these capabilities and installs only missing Debian packages. When the PBX is already complete, it skips both package installation and the package-index refresh.

## Installer changes

The installer supports the Debian 12 / FreePBX 17 support boundary. Discovery distinguishes native Asterisk server processes from remote consoles and checks the effective PBX Apache route, PHP handler, runtime user and primary group. Mixed mod_php/FPM routes must satisfy both profiles. Actual FPM patch versions are checked before mutation. Unsupported handlers, genuine root-run Asterisk daemons and shared files whose ownership cannot be preserved are reported before activation.

Fresh Framework comparison recognizes only the independently authenticated omitted-tooling layouts for 17.0.33, 17.0.33.1 through 17.0.33.5, and 17.0.34. Present tooling and runtime files still require their approved bytes. A differing `GPG.class.php` needs independent review of that exact version and file; this change does not approve the reporter's unknown file.

When a Framework change is selected in FreePBX Module Admin, SLL displays the tested stock versions on the confirmation page. Compare the proposed version and back up any custom Framework files before updating. For command-line and scheduled updates, see [Framework updates](docs/INSTALLER_OPERATIONS.md#freepbx-framework-updates).

Those qualified native layouts can retain `amp_conf/etc/init.d/freepbx.init` in the Framework module tree. The installer accepts only the known file already present with exact bytes from the same authenticated vendor package, a canonical root/native account role, safe nonexecutable permissions and no extended access ACL. Tighter permissions remain valid. It creates no init script and leaves existing reviewed inventories intact; changed files and unsupported metadata still require review.

Installer recovery retains worker leases in the root caller and root waiters while native helpers run. Configuration restoration and profile changes run under the actual settings lease, preserve monotonic MFA counters, and reject unrelated or unresolved changes. Rollback preserves independent edits outside complete SLL-managed configuration blocks, additional native recording rows and their fixed audio, and independent backup selections. Conflicts preserve recovery evidence. An old operational phone ledger is never restored.

Authenticated interrupted publication can be retried only when retained evidence proves its origin. Piper retries retain private failure evidence, verify existing console entry points and reserve extraction-entry headroom. Offline preparation checks selected optional voice pairs and requires stock Framework and Dashboard packages; see [offline preparation](docs/INSTALLER_OPERATIONS.md).

Release qualification included 482 isolated suites and a verified upgrade from 0.1.9-beta on FreePBX Framework 17.0.34. [Tested configurations and artifact hashes](docs/QUALIFICATION_MATRIX.md).

The profile and integration descriptions below document the released design. Standard requires nominal 4 GiB and two effective cores; explicit Lite requires nominal 2 GiB and two effective cores, limits desktops and phone contacts to 25 each and excludes Enterprise Labs/SSO. Eligible unattended callers select `--lite` explicitly, after `--upgrade` for an existing installation. Profile conversion and pending-setting restrictions remain required.

## Package verification and supported layouts

The updater resolves a release tag to its commit, verifies the publisher’s Ed25519 signature on `release-manifest.json`, checks both the installer and TGZ hashes, and hands the already verified local archive to the installer. Each release must publish `release-manifest.json` and `release-manifest.sig` alongside the TGZ. A fresh download still requires trusting the initial installer and its embedded public key. FreePBX’s locally generated module signatures serve a separate purpose.

For the published 0.2.5-beta release, the signed manifest binds the installer and `slsmassnotifyserver-0.2.5-beta.tgz` to `v0.2.5-beta`. Use the matching manifest and signature from the release.

Unsupported nonstandard FreePBX runtime layouts fail early with the required path/capability instead of being rewritten speculatively. A custom-built Asterisk that already provides a required capability is accepted; a missing unmanaged provider requires administrator repair. The installer does not replace custom Asterisk binaries, alter SIP peers, disable device security, or upgrade unrelated installed FreePBX modules.

## Install Hooks

The module install hook prepares the local PBX integration by applying managed configuration only:

- detects and installs only missing native prerequisites, then verifies the exact executable paths and PHP extensions used at runtime
- reports and validates the operating-system timezone before activation; preserves it unless `SLS_MASS_NOTIFY_TIMEZONE` explicitly selects another IANA timezone. Review or change it in the first-run UI wizard; the CLI does not prompt
- copies runtime scripts to `/usr/local/bin/sls_mass_notify`
- copies API endpoints to `/var/www/html/api/sipnotify` and `/var/www/html/api/sls-mass-notify`
- copies web assets to `/var/www/html/sls_mass_notify`
- creates the central config at `/var/lib/asterisk/SLS_Mass_Notifications_Plugin/mass-notifications.config` on a fresh install and preserves existing settings and credentials during updates; AES migration or key rotation can change the encrypted file's bytes without changing those settings
- has shell, Python, PHP, and API services read the central config directly
- initializes the email sender from the local Postfix/PBX identity on a fresh install. The local part defaults to `no-reply`, both parts can be edited, and opt-in system/error recipients remain separate from Weather and Lightning alert recipients
- installs the local AMI user through the FreePBX Manager module, which generates `/etc/asterisk/manager_additional.conf`, and uses FreePBX's validated loopback Manager host and port rather than assuming port 5038
- installs the direct audio and module-owned PJSIP auto-answer dialplan blocks in `/etc/asterisk/extensions_custom.conf`
- enables Apache directory access for the API/media paths
- installs the dashboard announcement widget compatibility files, rebuilds FreePBX Dashboard's persisted hook index, and verifies that the SIP NOTIFY announcement panel renders
- enforces `0640 asterisk:asterisk` on the protected central configuration after FreePBX ownership operations without changing its contents
- creates the Asterisk-owned one-minute Weather observer, a separate chronological delivery worker, and a bounded cross-zone destination-claim journal so overlapping zones cannot duplicate an alert to a shared target; adaptive Lightning polling uses current Weather.gov alerts plus the structured forecast period active at the current time, without spending Xweather tokens merely because thunder is forecast for a later period
- creates exactly one Asterisk-owned one-minute scheduled-announcement worker, verifies it as the `asterisk` account, and keeps its PBX-local execution ledger outside the module tree
- installs the ownership-safe **SLL Mass Notify Server - Paging Tone Opening**, **SLL Mass Notify Server - Paging Tone Closing**, **SLL Mass Notify Server - NWS Alert**, and **SLL Mass Notify Server - Lightning Alert** recordings and managed Asterisk audio. A conflicting user-owned recording stops installation instead of being overwritten
- verifies the real AMI contact-discovery and `PJSIPNotify` actions, matches registered numeric phones between the Asterisk CLI and AMI, checks spool access, sound links, WAV support, default audio formats, and the exact paging dialplan before reporting success
- verifies all Asterisk functions and applications used by the paging dialplan before module activation, including `PJSIP_HEADER`, `PJSIP_CONTACT`, `PJSIP_AOR`, `PJSIP_DIAL_CONTACTS`, `CUT`, `Page`, and ConfBridge. An installed but unloaded provider is loaded and rechecked; Asterisk package repair is disabled by default. An unavailable provider stops with its exact module path before replacement. Explicit distribution-only repair additionally verifies the installed package checksums, matching binary/provider package versions and the running daemon bytes; source-built providers require matching administrator-supplied build artifacts
- verifies every required Asterisk provider will load after restart. `autoload=no` systems must explicitly load each provider, and matching `noload` entries are rejected with the affected module name
- validates preserved central-config AMI credentials before activation and refuses a malformed legacy value without changing or printing it
- verifies the publisher-signed archive and installer before running packaged helpers, stages and syntax-checks the module, and retains root-private recovery material before activation. Fixed root helpers install protected files; FreePBX hooks and database integration run as `asterisk`. Failed activation restores validated static files and supported service state without rewinding delivery journals or invoking old module hooks as root
- compares every managed runtime, API, public asset, signer, and Dashboard file with its packaged source; stale managed files are removed without touching the central configuration or Piper models
- verifies the eight Piper models and their eight metadata files against pinned hashes, and performs real synthesis checks with the required installed English voices
- refuses to replace an existing `/usr/local/bin/piper` wrapper unless its contents prove it is already managed by SLL Mass Notify Server
- renders a phone image as the `asterisk` account in the real public media directory and retrieves the exact file through Apache
- completes an authenticated desktop live-SSE handshake without printing or storing the client password outside protected memory; Weather and Lightning publish the durable desktop record independently before the handset-only visual delay
- verifies an authenticated Control API status request when the Control API is enabled and loopback is allowed; disabled or deliberately loopback-blocked APIs remain valid configurations
- resolves every PJSIP contact for audio and pages them together through `Page()`/ConfBridge, so a softphone registration does not replace a desk phone registration. Mixed-family visual SIP NOTIFY uses contact-specific vendor payloads when URI routing is available and one safe generic endpoint payload otherwise; an unknown format alone does not block installation, and UDP/TCP/TLS SIP/SIPS URI syntax is retained
- accepts an authenticated Asterisk 22 `No Contacts found` AMI response as an authorized empty inventory on PBXs where no phones are currently registered, without accepting authentication or permission failures
- installs the signer from the authenticated publisher generation, checks protected expected module inventories before signing, and requires exact trusted status 129 for every touched module. Framework and Dashboard require an approved upstream/overlay baseline; existing local signatures alone cannot establish that baseline
- serializes install, update, repair, and uninstall work with the root maintenance lock. A child installer launched by the maintenance worker reuses the inherited lock instead of deadlocking, while direct CLI operations wait for an active maintenance transaction to finish
- performs one final signing pass after reload. A candidate `module.sig` is published only after FreePBX verifies it; a failed verification restores the previous signature
- records a failed install or repair in protected state and FreePBX notifications. Dashboard health shows a red fault with the failed stage and a possible next step until comprehensive integration, signature, runtime, and health verification completes successfully
- validates installer stage names against the protected transaction helper. Rejected transitions retain the last recorded stage so restoration can finish durably; settings snapshots survive all final checks until commit or verified rollback is recorded. An unfinished earlier attempt requires authenticated recovery before retrying
- installs the native FreePBX backup/restore adapters, checks module-based backup-job enrollment, and stages protected post-restore repair. A replacement PBX must already have this custom module installed before FreePBX can restore its module data

## First-Run Setup

1. Open **Mass Notify** in FreePBX or visit `/sll-admin` if you chose Dedicated or Both. New installs show the setup wizard as a modal overlay.
2. Read the beta/non-production warning and accept the at-your-own-risk acknowledgement.
3. Review and accept the AGPL-3.0-or-later license notice.
4. Read and accept the EULA.
5. Enable Weather Alerts only if you want U.S. weather.gov alerts.
6. If Weather Alerts is enabled, configure the primary Weather.gov forecast zone, for example `TXZ163`.
7. Select phone extensions and/or enabled desktop clients for that primary zone. Each zone can independently select quiet hours, email recipients, Discord webhooks, and generic HTTPS webhooks; manual tests do not send external messages. After setup, use **Weather Alerts > Manage Zone Groups** to add as many as four more independently routed zones.
8. Configure quiet hours and critical bypass events.
9. Choose whether to enable the Control API. It is disabled by default.
10. After setup, configure desktop app clients in **General Settings**, review detected phone formats, and add manual extension overrides through the extension-and-phone-family popup only where needed. Desktop lists longer than approximately five rows use the sticky-header scroll region.
11. Select the announcement and weather TTS voices. Fresh regular announcements default to Lessac; Weather and Lightning alerts default to Amy.
12. Review the announcement, Weather Alert, and Lightning Alert volume controls; fresh installs default all three to 25%.
13. Set notification log retention.
14. Optionally configure Xweather under **Lightning Alerts**. Up to five named trigger areas can each select a Weather Alert group, strike type, location, radius, phones, desktops, email recipients, quiet hours, and all-clear behavior; enabled shared webhooks remain managed in General Settings. Adaptive protection is enabled by default and can open from a qualifying current Weather.gov alert or from thunder in the forecast period active at that time, then remains open for the configured grace period. A later forecast period does not start paid polling before its boundary. Multiple active areas can consume the shared account allowance faster. Lightning volume defaults to 25%, and coordinate locations are spoken as “this area.”
15. After setup, review **General Settings > Delivery**. Email starts disabled on fresh installs. Configure Postfix and recipients before enabling it. The default sender is `no-reply` at the detected Postfix/PBX domain; both parts can be edited. Add system/error recipients only if those notices are wanted. Weather and Lightning recipients are selected in their individual groups. Discord and generic HTTPS webhooks use the same delivery manager.
16. Complete setup, then use FreePBX’s standard top-right **Apply Config** control when it appears.

Notification Logs supports combined event-type and PBX-local calendar-date filtering. General Settings keeps repair, complete uninstall, and configuration replacement in separate Danger Zone cards so the scope of each confirmed maintenance action remains clear.

If Piper voices are missing after installation, use **General Settings > Repair installation**. Repair first admits the protected release generation and then checks the managed speech environment. Unsafe ownership, links or unreviewed code require resolving the specific diagnostic before retrying.

To find a Weather.gov forecast zone, open the [official NWS Public Zone Maps](https://www.weather.gov/pimar/PubZone), choose the state, and find the three-digit zone number covering the location. Enter the two-letter state abbreviation, `Z`, and the three digits. For example, Texas zone `163` is `TXZ163`.

Scheduling supports one-time dates plus **Every 7 days** and **Every 14 days** recurrence. A repeating schedule starts at one future PBX-local date and time, then runs at that same local time. The module expands and validates a protected occurrence series covering up to five years; unsafe or ambiguous daylight-saving dates are rejected before the schedule is saved.

`fwconsole ma install` cannot safely ask interactive questions, so the mandatory setup wizard is implemented as this first-run FreePBX UI modal. Leave NWS disabled if the deployment only needs manual announcements, desktop notifications, SIP NOTIFY phone pushes, or TTS audio.

## Local channel checks and delivery state

General Settings can save up to ten named profiles with explicit phone/desktop targets and audio-only, visual-only, or combined checks. Save and apply the profile before running it. These checks use general-announcement audio settings and cooldown; they do not test the Weather.gov/Xweather fetch path and never send email or webhooks.

The paging answer timeout is one through five seconds, default five. It controls unanswered Page invitations, not visual-message expiry or the length of the prepared audio. Handsets still need correctly configured auto-answer.

Weather and Lightning observations are separate from queued delivery and external retries. Unsent work is bounded to one hour; interrupted work is marked uncertain and is not automatically replayed. NWS expiry/cancellation and current destination configuration are checked before submission. Consult the weather queue health check and channel logs when an observation exists without a delivered page.

Desktop protocol 2 fixes initial/reconnect event cursors and supports optional authenticated acknowledgments. The client must implement ACK to populate acknowledgment status. A connected stream is not proof of app display or human receipt.

## Runtime console

Installation, update and protected repair install and verify the publisher-authenticated `/usr/local/bin/slsconsole` entrypoint. Native restore checks its parity; rollback captures it, and uninstall removes it. Use `sudo slsconsole status`, `stop`, `start` or `reboot`. Stop pauses new notification admission, while existing calls and receipt tracking continue. Reboot restarts only the SLL phone collector and preserves a stopped state. Control commands preserve other active and staged configuration settings and do not restart PBX services. See README for the command table.

## Update Safety

Module code is installed under FreePBX modules. Runtime configuration is stored under:

```text
/var/lib/asterisk/SLS_Mass_Notifications_Plugin
```

Updates should not overwrite the central settings file. Use **General Settings → Updates and storage → Config Backup** before major updates.

The signed installer handles a missing `mass-notifications.config.lock` and recognized root/Asterisk ownership of valid active or pending settings. It validates the configurations, creates only an absent empty mutex, and repairs known file metadata through no-follow descriptors. Existing configuration bytes, encryption keys and mutex inodes are preserved. Do not use manual `touch`, broad `chown` or recursive permission changes to bypass a failure. Unknown ownership, links, malformed data and unapproved helpers require review. Installer diagnostics distinguish these checks from publisher approval and collector recovery; a successful verified retry clears the installation fault.

Portable `.config` exports include schedule definitions but not the PBX-local execution history, so importing one disables its schedules for review. Native FreePBX backups include the execution journal and use the replay-safe restore path described below.

The native FreePBX 17 backup adapter includes the protected config, schedule execution journal, custom module tones, SMS continuity when present, and a bounded operational evidence archive in module-based backup jobs. Historical queues, desktop inbox entries, storm state and incidents are archived for review, never reactivated. Weather/lightning automation and external voice remain disabled after restore until reviewed. See [recovery policy and acceptance checks](docs/RECOVERY.md). Installation and repair preserve each job’s module selections. Choose Mass Notifications and a storage destination in **Backup & Restore**. Verify a saved archive and test restoration on an isolated PBX. Restores validate manifest records, SHA-256 hashes, size limits, config structure, credentials, and WAV data before an atomic replacement, then run post-restore integration repair. Due or completed occurrences are not replayed. FreePBX cannot download an unknown custom module from this project automatically, so install `slsmassnotifyserver` on a replacement PBX before restoring its archive and keep an independent `.config` backup.

For a root-started native backup on a group-only filesystem, use `runuser -u asterisk -- fwconsole backup` with the original backup options and a destination writable by Asterisk. Check that FreePBX reports a successful backup. Its exit status can be zero even when it reports that the module produced no data.

Executable runtime, including Piper and the automatic updater, is root-owned. Mutable configuration, voices, recordings, journals and generated media remain in the Asterisk data folder. Periodic cleanup can remove unreferenced generated audio after fifteen minutes; active jobs, queue/voicemail leases and desktop references can retain it longer. Mailbox recordings follow FreePBX's retention policy. This separation prevents the service account from replacing privileged maintenance/update code; see [media retention](docs/RESOURCES.md#generated-media-and-history).

## FAQ

### Installer log and runtime errors

Ordinary `fwconsole reload` and Apply Config continue if the SLL phone collector is reconnecting, stopped or unable to authenticate. The reload logs a warning; SLL phone audio still requires a fresh authenticated heartbeat. Check `systemctl status sls-mass-notify-phone-events.service` and `journalctl -u sls-mass-notify-phone-events.service --no-pager -n 50`, then review SLL Help/Deployment readiness or run Repair Installation. Installation and post-restore verification still require a healthy collector. A full PBX restart is not required to diagnose this fault.

In 0.2.0-beta, removing a configured PJSIP extension or selected IVR does not block Core Apply Config through SLL. The affected paging menu or panic shortcut is withheld; stale staged SLL changes are deferred with active and staged settings preserved. Review and re-save the affected Paging audiences, callers or IVRs, or the Trigger caller selection, then use Apply Config again. Unrelated settings saves retain unchanged selected legacy audiences. Explicit Paging/Trigger edits and direct SLL apply still reject stale selections; malformed settings and database failures remain errors.

`AH00112: Warning: DocumentRoot [/invalid/folder/name] does not exist` is an Apache warning. If `apache2ctl configtest` exits successfully, it does not stop installation. The installer still requires valid Apache syntax and reachable PBX/API routes. Do not create that directory or change an unrelated virtual host merely to silence the warning. Keep the complete `/tmp/slsmassnotifyserver-install.log`; its stage and resource report identify the actual stop condition.

Free-space admission checks the filesystems containing the actual SLL directories, including dedicated or bind mounts. Shared filesystems are counted once. A small `/tmp` can use safe root-owned `/var/tmp` scratch space instead, and the selected location is printed in the log. There is no extra minimum on an unused parent directory. Insufficient target/scratch space still stops installation before dependency/module changes.

The 0.2.0-beta installer reserves its full installation scratch space before preparing files. If `/tmp` and `/var/tmp` are too small, it can use the fixed `/var/spool/sls-mass-notify-installer-tmp` directory on its actual filesystem. After admission, a new directory is created as root-owned mode `0710` with the canonical Asterisk primary group: native probes can traverse it, but cannot list or write its parent. An existing directory with different ownership, mode or links is refused for administrator review. The installer changes no mounts or volumes and does not remove unknown or retained recovery files. Runtime audio still uses its independently checked `/tmp` workspace.

Storage failures show required and available MiB on the affected filesystem. Read-only targets and exhausted inodes have separate errors; free space on another mount cannot satisfy these checks. Stage messages and protected-helper failures are saved in the installer log as well as displayed in the terminal.

The selected scratch filesystem also holds authenticated package review and rollback snapshots. Its budget includes the measured previous runtime/API/recording files and bounded upstream verification work. The permanent trust-generation budget applies to `/var/lib/sls-mass-notify-trust` on its actual mount. After a failed installation, preserve the printed recovery locations in root-private durable storage before rebooting or cleaning temporary files.

After an update-check failure, use **General Settings > Updates > Check for updates** to retry without installing, or **Retry update** to check and install a newer authenticated release. Network, TLS, GitHub rate-limit, policy and metadata failures have separate messages. These actions use saved/applied update policy and do not save other form changes.

The installer accepts an existing root- or Asterisk-owned regular log at `/tmp/slsmassnotifyserver-install.log`, secures the verified file, and keeps writing through its open descriptor even if FreePBX changes ownership. It does not disable Linux `protected_regular` or follow links. The uninstaller uses the same safeguards for its two diagnostic logs before removing anything.

On a minimal Debian 12 FreePBX host, missing Python is installed before opening the protected log. That initial package-manager output goes to the terminal. A broken existing interpreter is not replaced automatically. AMI, contact-inventory, and unauthenticated API probes use private temporary directories that are removed after the checks; failures retain their status and diagnostic summary in the installer log.

If a log is refused, inspect it with `stat` and check its parent directories. A symlink, hardlink, special file, or unexpected owner requires administrator review; do not work around this with `chmod 777`, disabled kernel protections, or a complete uninstall. Use a new absolute `SLS_MASS_NOTIFY_INSTALL_LOG` path inside a root-owned, non-writable directory if the old path must be preserved untouched.

For a runtime-integration failure, retain the installer log and the exact missing executable or mismatched file reported. For a Weather test where desktops succeed but the phone channel fails, check the matching `SIP_NOTIFY_TARGET` / `SIP_NOTIFY_RESULT` entries or sender error in `/var/log/sls_mass_notify.log`. The phone and desktop channels are independent; changing SIP transport or disabling TLS is not a general fix for that message.

### Audio reservation migration and recovery

Since `0.1.5-beta`, audio helpers share a permanent journal lock. Install the complete package: the Python queue/admission helpers, PHP dial-in paging, media cleanup, idle inspector, and maintenance guard must agree on `audio-reservations.lock`. Updating only one helper can leave processes coordinating through different locks.

The installer first drains normal workers and all live-paging slots, then holds shared locks on the permanent sidecar and any existing legacy JSON inode while it checks idle state and activates the new runtime. Standalone older audio helpers must finish too; an active or uninspectable process is a reason to defer installation, not to force it through. The collector is restarted during activation before the maintenance guard is released. Existing reservations and phone-delivery history remain in place; static rollback must not restore older operational journals.

If an error reports corrupt or empty audio reservation storage, an invalid initialization marker, unsafe ownership/linkage, or missing initialized storage, retain `audio-reservations.json`, `audio-reservations.lock`, and the installer log for diagnosis. Do not delete either file to clear the error, copy an older journal over it, or relax permissions. An uncertain commit may already contain the new reservation even though the caller received an error; do not assume it is safe to replay the announcement. Resolve the reported storage problem and confirm playback/queued work is idle before retrying maintenance. The normal installer does not reset this state or change live notification configuration to bypass the checks.

### Automatic repair and configuration variants

The supported target is FreePBX 17 on Debian 12 with the documented conventional paths and Asterisk service account. The installer checks capabilities instead of requiring one exact Asterisk build. It can install missing supported dependencies, load installed Asterisk providers, restore SLL-owned permissions, and regenerate and verify SLL integrations in FreePBX's required order. Asterisk package repair is off by default; see [custom Asterisk builds](docs/INSTALLER_OPERATIONS.md#custom-asterisk-builds) for the separate guarded distribution-only opt-in. It does not replace an administrator's custom Asterisk build or change `autoload`/`noload` policy to bypass a failed check.

Local web checks discover bounded Apache virtual-host ports and connect only to loopback while preserving the configured hostname for Host/SNI. Public forwarded ports remain separate from local listeners. These checks do not modify Apache listeners, firewall/NAT rules, or the configured public address, and cannot prove a remote phone can reach that address.

The SLL AMI account permits IPv4 and IPv6 loopback only. A saved literal `127.0.0.1` or `::1` is preserved; a new configuration follows FreePBX when its manager host explicitly selects `::1`. `localhost` retains the existing IPv4 interpretation. An IPv6-only deployment must use literal `::1` in both relevant configurations. A conflicting saved endpoint is reported for review rather than silently rewritten, and remote AMI is unsupported. No administrator-controlled AMI listener is changed.

For speech, an executable file alone is insufficient: the managed environment's interpreter, environment prefix, pip, pinned packages, and Piper startup are checked. A broken interpreter or pip triggers recreation of only the protected SLL virtual environment; package-version drift builds a checked replacement in a private namespace, then atomically exchanges it with the existing environment. Unsafe ownership, links, mounted subtrees, or unsupported wheel availability produce a specific error. Voice models and the central `.config` are preserved. This repair does not replace a broken system Python interpreter.

Repairs are followed by the same required postconditions as a new install, including API access under the web account, AMI capability checks after FreePBX reload, collector readiness, runtime parity, and local signatures. A failed upgrade attempts restoration and verifies the restored state. Incomplete restoration retains its recovery locations and fault notice. Hardware shortages, unrelated configuration faults, and unavailable external services cannot be fixed by skipping verification.

### Where do I finish setup?

The installer asks which interface to install. FreePBX runs the module installation hooks without further prompts. The setup wizard is shown as a first-run modal when the Dashboard announcement widget or a Mass Notifications page is opened.

### What is the central config file?

The source of truth is:

```text
/var/lib/asterisk/SLS_Mass_Notifications_Plugin/mass-notifications.config
```

### What should be backed up?

Use a module-based backup job and keep an encrypted settings export separately. Download it from **General Settings → Updates and storage → Config Backup**. Use **Danger Zone** for configuration replacement. See [backup verification and recovery](docs/RECOVERY.md) before applying a replacement.

### Can I install without NWS weather alerts?

Yes. Leave NWS disabled and use dashboard announcements, desktop notifications, direct Asterisk/PJSIP SIP NOTIFY, and TTS audio.

### Does audio require a FreePBX paging group?

No. The module uses the private Asterisk context `sls-alert-audio`.

### How do desktop clients receive live events?

Use the authenticated `/api/sipnotify/desktop/stream` server-sent-event endpoint. It uses the same per-client Basic credentials and target filtering as the `/api/sipnotify/desktop` JSON fallback.

The minimum supported desktop app is **1.0.17-beta**. General Settings preserves a higher site minimum. Help & Diagnostics flags older clients without blocking alert delivery. Older apps may still read a message even when you choose visual delivery only.

For dial-in pages, select the enrolled computers in **Dial-in Paging → Desktop listeners** and enable live paging in the app. Apply Config before testing. The installer checks the local route to `/api/sipnotify/desktop/page` without sending audio. If you use a reverse proxy, also allow this path through the same HTTPS origin as the desktop feed. See [Paging](docs/PAGING.md) and [desktop readiness](docs/DESKTOP_READINESS.md).

Desktop paging needs MixMonitor, signed linear audio and a working conversion path to 16 kHz. On a minimal Asterisk installation, a phone can play the page while the desktop gets no audio. Check that these modules are running before testing with a narrowband phone.

```bash
sudo asterisk -rx 'module show like app_mixmonitor.so'
sudo asterisk -rx 'module show like format_sln.so'
sudo asterisk -rx 'module show like codec_resample.so'
```

On Sangoma’s Asterisk 22 packages, `asterisk22-resample` supplies the converter separately. Use the package that matches your installed Asterisk build. If you maintain a custom build, check its audio converters with your Asterisk administrator.

### How are credentials generated?

Fresh installation generates random Control API, desktop encryption, desktop client, and AMI credentials when missing. These are stored in the central `.config` and preserved during updates.

### What does Email Sender Domain change?

It changes only the sender identity used by Mass Notify alert messages. The local part and DNS domain are editable; for example, `alerts` plus `example.com` produces `alerts@example.com`. The canonical values are stored in protected central config so they follow a backup or transplant, and validated settings may also be staged through the allowlisted Control API operation.

This does not configure Postfix, an SMTP relay, DNS, SPF, DKIM, DMARC, or PTR/reverse DNS. Confirm that the PBX mail transport and the selected domain's DNS policy authorize the sender before relying on external delivery.

## Uninstall

Use the included uninstaller as root; no download or additional SLL software is required. The default also retains delivery history, audit logs and media in place. It authenticates teardown helpers from the retained publisher generation even if unrelated runtime workers are missing, including `sls_privileged_install.py`. It drains notification workers and refuses active phone delivery before teardown. Unexpected cron read/write failures require review and cannot replace unrelated jobs. See [offline removal and retry](docs/INSTALLER_OPERATIONS.md#included-offline-removal) for approved-state recovery after interrupted teardown.

The default uninstall preserves the central config, config backups, uploaded tones, and `schedule-executions.json`. Preserving the PBX-local execution ledger prevents completed schedules from replaying after reinstall. The uninstaller removes Manager records whose credentials and loopback policy prove SLL ownership, checks removed Apache/Asterisk files, and verifies the approved Dashboard and Framework inventories. Native System Recordings and audio remain available for independent PBX references. Before the module hook removes the normal signer copies, the uninstaller saves authenticated local helpers for stock-module cleanup; failed attempts retain their referenced recovery copies. Native Manager account absence is reported separately as verified absent, daemon absent or pending verification. Existing authenticated sessions are outside that read-only check and are not disconnected. A reload warning can leave a loaded SLL Manager account active; retained `--verify-runtime` checks remain available after retry or purge. Set `SLS_MASS_NOTIFY_PURGE_CONFIG=1` only when retained SLL deployment data should also be removed. Recovery keys, trust records and protected removal evidence remain preserved.

```bash
sudo slsconsole uninstall
# Direct included command:
sudo /usr/local/bin/sls_mass_notify/sls_mass_notify_uninstall.sh
```

## Authenticated installation and recovery

The installer verifies the candidate SLL release and approves the previous release before changing protected runtime or maintenance. Existing reviewed Framework/Dashboard inventories remain authoritative for their recorded versions. A stock version change is reverified from the signed upstream package at the installed version. If they are missing, the installer downloads GPG-signed upstream packages at the exact installed versions, verifies the pinned FreePBX signing key, and compares deployed files with upstream bytes plus signed SLL Dashboard widgets and any authenticated legacy SLL menu placement from a previous installation. SLL registers Mass Notify navigation in its own module metadata. It accounts for Framework web-file mappings, installer-only omissions and the supported spinner symlink. It neither replaces stock files nor approves arbitrary live hashes.

Unknown differences stop preparation before mutation. The installer prints a retained root-private review directory containing `review-required.json`; independently review each reported change before supplying an approved inventory and its digest. Existing local branding and security changes must be preserved. See [the trust inventory procedure](docs/privileged-trust.md).

For the previous root runtime, missing helpers are reconstructed only from the authenticated previous release. Recognized CPython cache files for those signed sources are copied into `runtime-cache-recovery` in the review directory and removed before the rollback snapshot. Their contents are never loaded or approved for execution. Inventory-only mode performs neither operation. Changed source files, unknown leftovers, links and writable runtime entries still stop installation; `runtime-review-required.json` identifies unapproved files and changes. Preserve that report and investigate before retrying.

Authenticated inspection is designed to collect private inventory without bootstrapping FreePBX, installing dependencies, creating worker/settings locks, rotating keys, changing trust pointers or writing Dashboard failure notices. The 0.2.0-beta installer can provide an independently authenticated recovery carrier. Retired uppercase V0.1.9-beta and withdrawn v0.1.10-beta downloads must not be used.

For disconnected preparation, set `SLS_MASS_NOTIFY_UPSTREAM_PACKAGES` to a root-owned directory containing `dashboard-<installed-version>.tgz.gpg` and `framework-<installed-version>.tgz.gpg`. After a stock module update, include the signed packages for both the installed and previously approved versions when the protected package cache lacks either. This allows the installer to distinguish site changes from vendor changes. If no protected previous-release generation exists, supply all three root-protected paths: `SLS_MASS_NOTIFY_PREVIOUS_TGZ`, `SLS_MASS_NOTIFY_PREVIOUS_MANIFEST` and `SLS_MASS_NOTIFY_PREVIOUS_MANIFEST_SIGNATURE`. Otherwise the installer obtains the previous signed assets from the official release. These sources are authenticated before use; a previous local module signature does not establish trust.

The supported legacy Piper compatibility layout contains only `venv/bin/piper -> /usr/local/bin/piper`. The installer validates its exact contents and safe ownership/modes, retains recovery metadata, then recreates root-owned compatibility directories. A known authenticated wrapper missing its execute bit is repaired by dependency preparation. Unknown executables, additional files, unsafe links and writable environments require investigation; do not recursively change ownership to bypass validation.

The historical uppercase V0.1.9-beta release was withdrawn. Its H hashes and bounded historical test results remain in the [qualification matrix](docs/QUALIFICATION_MATRIX.md) for evidence identification. The immutable `V0.1.9-beta` tag is retired. The published correction retains software version 0.1.9-beta, immutable reserved tag `release-0.1.9-beta`, with separately qualified signed assets.

Keep all recovery paths printed by a failed installer. Static recovery preserves the original snapshot and does not rewind notification or schedule execution history. Rollback restores the previous maintenance schedule only after its release, recovered web files and root runtime match the approval made before installation. If any recovery check fails, SLL root jobs remain disabled and the installer reports the failed postcondition and recovery paths. A restored file tree alone is not sufficient proof of a complete repair.

**After rollback**, FreePBX may still show **Apply Config** because native module registration sets a PBX-wide flag. Review pending PBX changes with the other administrators before applying them. SLL leaves that flag under FreePBX control and verifies the saved and pending SLL configuration separately. A later manual FreePBX reload can reschedule its own playback cleanup and module update checks.

The release separately preserves proved MFA consumption: only increasing TOTP counters and their associated operator-access revision may be carried into durable recovery targets while every other setting remains exact. Original snapshots and installer write intentions stay unchanged. Existing pending settings retain unrelated staged values; divergent operator policy, unproved changes and unfinished immediate-settings transactions remain conflicts. Future installer writes retain their exact ciphertext before publishing the hash intention, allowing later MFA progress to be proved without guessing encrypted bytes. See [MFA preservation and crash retry](docs/INSTALLER_OPERATIONS.md#mfa-consumption-during-recovery).

The user reports that 0.1.10-beta installed successfully, passed 16 doctor checks and preserved MFA/settings/keys after the administrator explicitly accepted 21 missing history records. This is user-reported, not independent target qualification of the new 0.1.9-beta artifacts. Generic unknown loss still requires matching evidence or a valid explicit administrator decision. The disposable J fixture used its own full matching backup to prove 21 expired rows; that different fixture is not the administrator's acceptance of actual target loss.

The installer verifies that generated image/XML requests pass through the configured [media access policy](docs/MEDIA_ACCESS.md), including legacy API aliases. It preserves existing restrictions, enables the required Apache modules idempotently, and distinguishes an intentional network denial from broken routing. Policy settings remain in the central `.config`; changing them does not restart the firewall or PBX.


### Candidate prerequisites and release trust

If Debian is already updating packages, SLL gives its package manager up to 90 seconds to acquire the lock. If the lock is still held, the installer identifies the conflict as `debian_package_manager_busy`. Let the current operation finish, leave the lock files in place and rerun the authenticated installer.

Dependency repair checks the selected CLI PHP version, installs its matching SQLite, cURL, XML/DOM and other required packages, then verifies loaded CLI extensions. Post-install verification separately probes the PHP handler serving the local API route, so a mismatched Apache/FPM PHP version cannot silently pass on CLI checks alone. Missing interpreter/package metadata, failed package operations and extensions that remain unloaded produce specific errors. JavaScript actions require `/usr/bin/node`; enabled CAP feeds require DOM and cURL. Resource shortages do not trigger destructive reconfiguration.

When the served handler is PHP-FPM, activation and rollback reload its qualified versioned service to replace cached code. FPM may close active web requests during reload; desktop streams reconnect. The installer verifies the release version through the served API afterward. This does not restart Asterisk or change PHP settings.

The current self-signing key is preserved. Release manifests now include signed expiry metadata. Optional reviewed publisher rotation/revocation and root offline recovery are documented in [Release Trust](docs/RELEASE_TRUST.md). Do not initialize a stricter publisher policy merely to troubleshoot an install: initialization intentionally disables legacy manifests without expiry metadata.

Fresh Standard installation detects configured internal PJSIP phones and their registered contacts, excluding trunks. Phone capacity remains 25 for up to 25 contacts, then rounds up to the next 50: 79/89 selects 100, and 125 selects 150. Lite installation accepts at most 25 detected contacts and keeps capacity at 25. Offline configured devices reserve one slot each. The selected capacity must pass the profile's combined resource check before any dependency/module changes, and again before configuration creation. The setup wizard displays this detected capacity and profile. Upgrades preserve saved limits and profile unless the verified installer receives an explicit profile flag; failed or incomplete inventories stop with an actionable error instead of guessing.

Setup offers an IANA timezone selector. Leaving the existing timezone selected preserves it; an explicit change is applied by the protected maintenance worker. The CLI installer keeps the existing timezone unless SLS_MASS_NOTIFY_TIMEZONE is supplied. See README for combined capacity and dedicated free-space budgets.

### Resource and recovery diagnostics

A nominal 4 GiB Standard host or 2 GiB Lite host may report up to the smaller of 256 MiB or one-sixteenth less RAM for kernel reservations. A container with an enforced cgroup allocation below the nominal tier receives no allowance. Reducing capacity below the selected profile's minimum does not lower its baseline. Runtime UI checks exclude installation-only archive, dependency and rollback storage.

The signed candidate is measured before dependency repair. Each filesystem must have the reported free bytes and inodes. Persistent SLL paths cannot use tmpfs; a volatile scratch directory is budgeted against RAM and the installer prefers a safe persistent `/var/tmp` when available. Sparse/compressed recovery copies use logical size. Metadata scans are bounded and identify unreadable paths or scan limits explicitly.

The installer copies the candidate into a private directory on the module filesystem before renaming it. Previous modules stay on that filesystem for rollback, regardless of `/tmp` or `/var/tmp` mounts. Service masks, runtime-only enablement, custom collector units and drop-ins require administrator review before mutation. Idle collector repair preserves closed batches and requires the new collector to reconcile orphaned reservations; it never clears live ledgers to force installation through.

Full signed-release and stock approval precede optional package, provider and spool repairs. Minimal missing logging/FreePBX bootstrap utilities may be installed earlier to validate the platform; these are reported. Approved system package and prerequisite-module installations remain installed after a module rollback. Back up the PBX before maintenance. If an encrypted upgrade reports `config_crypto_dependency_missing`, restore Debian’s `python3-cryptography` package and retry; do not regenerate encryption keys or replace the configuration.

Paging failures include a safe `phone_error` code in the Asterisk/PHP error log. `phone_live_contact_unidentified` means several registrations could not be distinguished behind a proxy; repair the caller’s registration/address mapping. A sole recipient on the caller’s extension requires another registered handset. Live paging never calls back the originating contact.

The supported adapter remains Debian 12, FreePBX 17 and the documented runtime paths. Different architectures require the pinned binary wheels; containers need private mount namespaces and `renameat2` for atomic Piper replacement. Unsupported layouts or missing namespace capability stop with a specific explanation instead of creating a second runtime tree or changing host networking.

### Version transitions

Use the signed 0.2.5-beta installer to upgrade an existing PBX. The updater skips equal and older versions. For a same-version repair or an unfinished transaction, follow the [recovery procedure](docs/INSTALLER_OPERATIONS.md#interrupted-installations).
