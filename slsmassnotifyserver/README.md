<p align="center">
  <a href="https://southlandlabs.dev/projects/mass-notify/server"><img src="https://southlandlabs.dev/images/mass-notify-server.png?v=20261029" width="128" alt="SLL Mass Notify Server"></a>
</p>

# SLL Mass Notify Server

Send phone pages, desktop alerts, email, SMS and webhooks from FreePBX. Schedule announcements, publish weather alerts, and see results for each destination.

[Southland Labs](https://southlandlabs.dev) builds SLL for **FreePBX 17 on Debian 12 (amd64)**. [0.2.2-beta](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.2.2-beta) is the published release.

> Beta software. Do not rely on it for critical or urgent notifications. Test your phones, network and delivery providers before use.

[Install or update](#install-or-update) · [Requirements](#requirements) · [Features](#features) · [Documentation](#documentation) · [Changelog](CHANGELOG.md) · [Report an issue](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/issues)

## Administration in 0.2.3-beta (unpublished)

Choose **FreePBX** to keep the Announcements widget on the Dashboard. **Dedicated** puts SLL at `/sll-admin` and hides the widget. **Both** keeps the widget in its saved position and adds the dedicated page. Upgrades remember your choice.

Open **Mass Notify → General Settings → Administration** to check the page, change its start screen or pause access. The page uses your existing FreePBX sign-in over HTTPS. [Check version requirements and recovery instructions](INSTALL.md#administration-in-the-023-beta-candidate).

Under **Phones and address**, set **Desktop app and API hostname** to the HTTPS name your desktop clients use. SLL also uses this host for phone images. SIP registration stays on the phone system’s configured domain.

## Install or update

The commands below install the published **0.2.2-beta** and verify the bootstrap checksum. For an existing installation, use `--upgrade` so the bootstrap verifies the release against your installed publisher policy. Preserve any failed transaction directory for recovery.

**Fresh installation**

```bash
curl --fail --location --proto '=https' --tlsv1.2 -o sls-bootstrap.sh \
  https://raw.githubusercontent.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/v0.2.2-beta/tools/install_bootstrap.sh &&
printf '%s\n' '4cb772cb82f3c2c7ce7754efcc25d3cf265ce50b388b3f00b5dd042a05b20aa1  sls-bootstrap.sh' | sha256sum --check &&
sudo bash ./sls-bootstrap.sh 0.2.2-beta
```

**Upgrade an existing installation**

```bash
curl --fail --location --proto '=https' --tlsv1.2 -o sls-bootstrap.sh \
  https://raw.githubusercontent.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/v0.2.2-beta/tools/install_bootstrap.sh &&
printf '%s\n' '4cb772cb82f3c2c7ce7754efcc25d3cf265ce50b388b3f00b5dd042a05b20aa1  sls-bootstrap.sh' | sha256sum --check &&
sudo bash ./sls-bootstrap.sh 0.2.2-beta --upgrade
```

For eligible unattended Lite installations, explicitly add `--lite` after the version and any `--upgrade` option. For interrupted installations, preserve the transaction path printed by the installer and follow the [recovery guide](docs/INSTALLER_OPERATIONS.md#interrupted-installations).

## Requirements

| Profile | Minimum resources | Limits |
| --- | --- | --- |
| Standard | 2 effective CPU cores, nominal 4 GiB RAM | Starts at 25 desktops and 25 phone contacts; higher capacity needs more resources. |
| Lite | 2 effective CPU cores, nominal 2 GiB RAM | 25 desktops, 25 phone contacts; Enterprise Labs and enterprise SSO unavailable. |

The locked speech runtime requires an x86-64-v2 CPU on every CPU available to the process. AVX is not required. Virtual machines must expose those features; the installer reports missing features before preparing SLL state.

The installer offers Lite on eligible low-memory hosts and asks before proceeding. Lite runs one speech renderer with two waiting jobs. Four desktops can stream at once, with polling for the others. Weather and Lightning share one delivery worker. Saved Enterprise settings are retained.

Allow separate space for PBX recordings and backups. [CPU, memory and storage requirements](docs/RESOURCES.md).

## Features

| Feature | Details |
| --- | --- |
| Announcements | Phone audio and displays, desktop messages, email, SMS and webhooks with per-destination results. |
| Scheduling | One-time and repeating announcements, calendars, holidays and reviewed imports. |
| Weather and lightning | Weather.gov alerts and configured lightning providers, with separate audiences and delivery settings. |
| Paging | Dial-in groups, caller restrictions, live audio and optional voicemail delivery. |
| Operators and incidents | Scoped accounts, passkeys or TOTP, incident templates, drills, responses and reports. |
| Enterprise Labs | Optional SSO, remote-site coordination, device integrations and automation. Disabled by default; unavailable in Lite. |

Optional channels require their own setup. Email uses local Postfix; SMS and cloud services need provider accounts. The [desktop app](https://github.com/vipgabe09267/SouthlandServers_Mass_Notify_app) is a separate project.

Delivery reports distinguish submission from confirmed receipt. A mail server accepting a message does not prove inbox delivery, and a phone answering does not prove someone heard the whole announcement. Uncertain submissions are not automatically replayed. See [delivery behavior](docs/DELIVERY.md).

## Service commands

| Command | Action |
| --- | --- |
| `sudo slsconsole status` | Show notification and collector status. |
| `sudo slsconsole doctor` | Check installation health without sending notifications. |
| `sudo slsconsole stop` | Pause new SLL notifications. |
| `sudo slsconsole start` | Resume SLL notifications. |
| `sudo slsconsole reboot` | Restart the SLL collector. |
| `slsconsole help` | List available commands. |

For a named Apache site, run `sudo slsconsole doctor --public-host fpbx.example.org` with your saved HTTPS hostname. Doctor checks the local web server over loopback. Check access from a desktop separately.

These commands leave the PBX and Asterisk running. Add `--json` to status and doctor for scripts.

## Repair and recovery

For authenticated repair, keep the signed assets, publisher policy and failed transaction directory. The installer checks configuration changes and retained history before restoring service. [Recovery procedure](docs/INSTALLER_OPERATIONS.md#interrupted-installations).

Export configuration under **General Settings > Config Backup**. Keep the export passphrase separately. Protect the entire FreePBX backup archive. It includes the configuration recovery key. See [backup and restore](docs/RECOVERY.md).

## Uninstall

The included uninstaller works offline:

```bash
sudo slsconsole uninstall
# Equivalent local script:
sudo /usr/local/bin/sls_mass_notify/sls_mass_notify_uninstall.sh
```

Normal removal preserves configuration, backups, recordings and history. Use `sudo slsconsole uninstall --purge` only when you intend to delete retained SLL data. See [removal and purge](INSTALL.md#uninstall).

## Documentation

- [Installation](INSTALL.md), [resource requirements](docs/RESOURCES.md), and [troubleshooting](docs/INSTALLER_OPERATIONS.md)
- [Paging](docs/PAGING.md), [scheduling](docs/SCHEDULING.md), and [locations](docs/LOCATIONS.md)
- [Operators](docs/OPERATORS.md), [incidents](docs/INCIDENT_API.md), and [triggers](docs/TRIGGERS.md)
- [Control API](docs/CONTROL_API.md), [OpenAPI](docs/openapi.json), and [desktop compatibility](docs/DESKTOP_READINESS.md)
- [Enterprise setup](docs/ENTERPRISE_INTEGRATIONS.md), [identity](docs/ENTERPRISE_IDENTITY.md), and [remote sites](docs/ENTERPRISE_CLUSTER.md)
- [Changelog](CHANGELOG.md), [security policy](SECURITY.md), and [qualification results](docs/QUALIFICATION_MATRIX.md)

For development and release checks, see [VALIDATION.md](docs/VALIDATION.md). On a PBX, run source tests through `sudo bash tools/run_isolated_tests.sh --build` so fixtures cannot use live PBX state.

Licensed under [AGPL-3.0-or-later](LICENSE).

[Project page](https://southlandlabs.dev/projects/mass-notify/server) · [Southland Labs](https://southlandlabs.dev) · [Discord](https://southlandlabs.dev/discord) · [GitHub issues](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/issues)
