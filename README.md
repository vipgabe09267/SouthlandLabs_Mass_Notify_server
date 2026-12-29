<p align="center">
  <a href="https://southlandlabs.dev/projects/mass-notify/server"><img src="https://southlandlabs.dev/images/mass-notify-server.png?v=20261029" width="128" alt="SLL Mass Notify Server"></a>
</p>

# SLL Mass Notify Server

Send a page to desk phones, show a message on desktops, and notify people by email, SMS or webhook from one FreePBX announcement. Schedule recurring messages, set up dial-in paging and review delivery results for each destination.

**[0.2.6-beta](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.2.6-beta)** · FreePBX 17 · Debian 12 (amd64) · [Changelog](CHANGELOG.md)

**New in 0.2.6-beta** · Panic calls hang up after confirmation. Incident details show what happened at each phone. Dial-in Paging hides inactive desktops by default, and backup checks now verify the snapshot before handing it to FreePBX. [See all changes](CHANGELOG.md#026-beta)

> **Beta software.** Test your phones, desktop clients and delivery providers before use. Do not rely on SLL for emergency or life-safety alerts.

[Install or update](#install-or-update) · [Requirements](#requirements) · [Features](#features) · [Service commands](#service-commands) · [Documentation](#documentation)

## Desktop audio and live paging

Use Windows app **1.0.17-beta or later**. Older versions show **Update required** in Help & Diagnostics and can still receive alerts.

- **Announcements** can request silence, a local chime, speech or both. Local mute still applies. Earlier clients may read a message even when you select silence.
- **Dial-in Paging** can include selected desktops alongside phones or on their own. Select the computers under **Desktop listeners** in the paging group, then save and apply the changes. Each listener must enable live paging in the app. Inactive desktops are hidden by default. Existing group members stay visible. See [Desktop listeners](docs/PAGING.md#desktop-listeners).

## Additional weather alerts

Under **Weather Alerts → Additional NWS events**, select the products you want and review each zone’s recipients before applying. These choices apply to every matching zone. None are selected on upgrade.

| Optional products | Display priority | Default quiet-hours bypass |
| --- | --- | --- |
| Blizzard Warning, Extreme Cold Warning, Extreme Wind Warning, Fire Warning, Freeze Warning, Snow Squall Warning | Urgent | No |
| Dust Advisory, Storm Surge Watch, Tsunami Watch | Notice | No |

Unselected and unsupported event types are skipped on every channel. Check the event name in Notification Logs. Selecting a product does not add recipients or grant a quiet-hours exception.

## Choose where to manage announcements

The optional administration page runs at `https://<your-FreePBX-host>/sll-admin`. Choose an interface in the installer or pass the corresponding option on the command line.

| Mode | Announcements on the FreePBX Dashboard | Dedicated page | Installer option |
| --- | --- | --- | --- |
| FreePBX | Shown | Off | `--admin-ui freepbx` |
| Dedicated | Hidden | On | `--admin-ui dedicated` |
| Both | Shown in its saved position | On | `--admin-ui both` |

Choose **Both** if you want to use the dedicated page and keep the Dashboard widget. Both interfaces share the same settings and history. The dedicated page uses your existing FreePBX sign-in and permissions over HTTPS. It needs no additional port or SLL administrator password.

In **Mass Notify → General Settings → Administration**, you can check the page, choose its start screen or pause access. The installer remembers your choice on upgrade. [Interface requirements and management](INSTALL.md#administration-modes)

## Install or update

Check the [module versions](#requirements) first. For an upgrade, take a FreePBX backup and keep a separate SLL configuration export. Run the appropriate command on the PBX during a maintenance window.

### Upgrade an existing installation

```bash
curl --fail --location --proto '=https' --tlsv1.2 -o sls-bootstrap.sh \
  https://raw.githubusercontent.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/v0.2.6-beta/tools/install_bootstrap.sh &&
printf '%s\n' '6396cb691cba8e35fc93430808cbfe9ff2de6f67d64c8ccd9d10837bba930114  sls-bootstrap.sh' | sha256sum --check &&
sudo bash ./sls-bootstrap.sh 0.2.6-beta --upgrade
```

### Fresh installation

```bash
curl --fail --location --proto '=https' --tlsv1.2 -o sls-bootstrap.sh \
  https://raw.githubusercontent.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/v0.2.6-beta/tools/install_bootstrap.sh &&
printf '%s\n' '6396cb691cba8e35fc93430808cbfe9ff2de6f67d64c8ccd9d10837bba930114  sls-bootstrap.sh' | sha256sum --check &&
sudo bash ./sls-bootstrap.sh 0.2.6-beta
```

Each command checks the bootstrap before it runs. The bootstrap verifies the publisher signature and the installer checks the module archive. Keep `--upgrade` on an existing PBX so verification uses its installed publisher policy. [Release verification](docs/FIRST_INSTALL_VERIFICATION.md) · [Offline installation](docs/INSTALLER_OPERATIONS.md#offline-support-bundles)

For unattended installation, append the interface option to the last command. For example, use `--upgrade --admin-ui both` to add the dedicated page. On an eligible low-memory host, put `--lite` before `--admin-ui`.

### After installation

1. Open **Mass Notify** in FreePBX or visit `/sll-admin` if you enabled it. Complete [first-run setup](INSTALL.md#first-run-setup) on a new PBX.
2. Under **General Settings → Phones and address**, set **Desktop app and API hostname** to the HTTPS host your desktop clients use. This also supplies the host for phone images. SIP registration keeps its own domain.
3. Run `sudo slsconsole doctor` and check access from a desktop. If you use a reverse proxy, verify the [local HTTPS origin](docs/INSTALLER_OPERATIONS.md#read-only-diagnostics) and the public address separately.

## Requirements

Use **FreePBX 17 on Debian 12 (amd64)** with Asterisk, PJSIP, Apache and cron. The installer checks these FreePBX module versions before activation.

| Module | Minimum version |
| --- | --- |
| Framework | 17.0.35 |
| Core | 17.0.19 |
| Dashboard | 17.0.5 |
| Backup & Restore | 17.0.13 |
| System Recordings | 17.0.6 |

The **Dashboard widget** requires the tested pair of Framework **17.0.35** and Dashboard **17.0.5**. If you have a newer pair that meets the minimums, choose **Dedicated**. It requires HTTPS and FreePBX database or User Manager authentication. Review any needed module updates in **Admin → Module Admin**.

| Profile | Minimum resources | Capacity |
| --- | --- | --- |
| Standard | 2 effective CPU cores, 4 GiB RAM | Starts at 25 desktops and 25 phone contacts. Higher capacity requires more resources. |
| Lite | 2 effective CPU cores, 2 GiB RAM | Up to 25 desktops and 25 phone contacts. Enterprise Labs and enterprise SSO are unavailable. |

The speech engine requires x86-64-v2 on every available CPU. AVX is optional. Allow separate space for recordings and backups. [Full prerequisites](INSTALL.md#requirements) · [Capacity and storage](docs/RESOURCES.md)

## Features

| Feature | What you can do |
| --- | --- |
| Announcements | Combine phone audio and displays, desktop messages, email, SMS and webhooks. |
| Scheduling | Plan one-time and repeating announcements with calendars and holidays. |
| Weather and lightning | Route alerts from Weather.gov and configured lightning providers to separate audiences. |
| Paging | Set up dial-in groups, caller restrictions, live audio and optional voicemail delivery. |
| Operators and incidents | Assign scoped accounts, use passkeys or TOTP, run drills and track responses. |
| Enterprise Labs | Enable SSO, remote-site coordination, device integrations and automation on Standard. |

The [desktop app](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_app) is a separate download. Email uses local Postfix. SMS and cloud services require provider accounts.

Delivery reports distinguish submission from confirmed receipt. For example, a mail server can accept a message without delivering it to the inbox. Check **Notification Logs** before retrying an uncertain submission. [How delivery works](docs/DELIVERY.md)

## Service commands

| Command | Action |
| --- | --- |
| `sudo slsconsole status` | Show notification and collector status. |
| `sudo slsconsole doctor` | Check installation health without sending notifications. |
| `sudo slsconsole stop` | Pause new SLL notifications. |
| `sudo slsconsole start` | Resume SLL notifications. |
| `sudo slsconsole reboot` | Restart the SLL collector. |
| `slsconsole help` | List available commands. |

These commands leave FreePBX and Asterisk running. Add `--json` to `status` or `doctor` for scripts. For a named Apache site, use `sudo slsconsole doctor --public-host fpbx.example.org` with your saved HTTPS hostname.

## Repair and recovery

If installation stops, keep the signed assets, log and transaction directory printed by the installer. Follow the [interrupted installation procedure](docs/INSTALLER_OPERATIONS.md#interrupted-installations) before retrying.

Export your configuration under **General Settings → Updates and storage → Config Backup**. Keep the passphrase separately. Protect the entire FreePBX backup archive because it contains the configuration recovery key. [Backup and restore](docs/RECOVERY.md)

## Uninstall

Run `sudo slsconsole uninstall` to remove the module offline while keeping configuration, backups, recordings and history. Review the [removal guide](INSTALL.md#uninstall) before permanently deleting retained data.

## Documentation

- [Installation](INSTALL.md) · [Resource requirements](docs/RESOURCES.md) · [Troubleshooting](docs/INSTALLER_OPERATIONS.md)
- [Paging](docs/PAGING.md) · [Scheduling](docs/SCHEDULING.md) · [Locations](docs/LOCATIONS.md)
- [Operators](docs/OPERATORS.md) · [Incidents](docs/INCIDENT_API.md) · [Triggers](docs/TRIGGERS.md)
- [Control API](docs/CONTROL_API.md) · [OpenAPI](docs/openapi.json) · [Desktop compatibility](docs/DESKTOP_READINESS.md) · [App developer guide](docs/DESKTOP_APP_1.0.17-beta.md)
- [Enterprise setup](docs/ENTERPRISE_INTEGRATIONS.md) · [Identity](docs/ENTERPRISE_IDENTITY.md) · [Remote sites](docs/ENTERPRISE_CLUSTER.md)
- [Security policy](SECURITY.md) · [Qualification results](docs/QUALIFICATION_MATRIX.md) · [Development and validation](docs/VALIDATION.md)

On a PBX, run source tests through `sudo bash tools/run_isolated_tests.sh --build` to keep test traffic and data isolated from the live system.

[Southland Labs](https://southlandlabs.dev/projects/mass-notify/server) · [Discord](https://southlandlabs.dev/discord) · [Report an issue](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/issues) · [AGPL-3.0-or-later](LICENSE)
