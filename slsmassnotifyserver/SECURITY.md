# Security policy

SLL Mass Notify Server is beta software for noncritical use. Do not rely on it for emergency or life-safety alerts.

## Reporting a vulnerability

Use [GitHub private reporting](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/security/advisories/new). If you cannot use GitHub, send a short description to `gabe09267@gmail.com` and arrange a secure transfer before sending files. Keep sensitive reports out of public issues and Discord.

Include the SLL, FreePBX and Asterisk versions, which interface was affected, what you expected, what happened and how to reproduce it on a test system. Redact user identities, recipient details, message content, private addresses and credentials. Never attach a configuration export, backup, recovery key or live access link. The [support report](docs/DEPLOYMENT_READINESS.md) is designed for diagnostics.

## Supported releases

The supported prerelease is currently `0.2.2-beta`. Use its [signed release assets](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.2.2-beta). Version 0.2.3-beta is an unpublished candidate. The older `V0.1.9-beta` and `v0.1.10-beta` downloads were withdrawn.

Verify the bootstrap checksum and use `--upgrade` on installed systems. The installer checks the publisher signature and the installer and package hashes. The updater skips equal versions. Use the authenticated manual installer for an approved same-version correction. [Release verification](docs/RELEASE_TRUST.md)

## Administrative and authentication boundaries

Restrict the FreePBX site to trusted administrators. Use HTTPS and keep FreePBX, its modules and the operating system patched.

In 0.2.3-beta the optional `/sll-admin` page uses the existing HTTPS site. Its navigation can load before sign-in. FreePBX checks the session and section permissions for the settings inside it. SLL applies its role checks and form protections there too. Only a full FreePBX administrator can change page access or the start page over HTTPS.

Pausing the page blocks new visits. Existing sessions and the native FreePBX pages remain available. To revoke access, change the account’s FreePBX permissions and SLL role. Sign out ends the shared FreePBX session in that browser. The [operator portal](docs/OPERATORS.md) at `/mass-notify/` has separate credentials and permissions.

## APIs, recipients and proxy trust

Use individual desktop enrollments over HTTPS. Revoke unused enrollments and rotate exposed credentials. Restrict the [Control API](docs/CONTROL_API.md) to the operations and destinations each integration needs. Treat temporary phone image URLs as credentials until they expire. [Media access](docs/MEDIA_ACCESS.md)

Set the desktop and API hostname explicitly. The reverse proxy must pass the required SLL routes to the correct FreePBX site. Keep the origin private and preserve the site’s certificate checks and header cleanup. The web hostname does not configure SIP registration. Keep Asterisk Manager access on loopback.

## Configuration, secrets and backups

Active and staged configuration use AES-256-GCM. Protect the [keyring and settings](docs/CONFIGURATION_SECURITY.md) together. The PBX runtime account can read the credentials it uses.

| Data | Handling |
| --- | --- |
| FreePBX Backup | Encrypt the entire archive and limit access. It contains the recovery key along with the encrypted configuration. |
| Password-protected configuration export | Store the passphrase separately. SLL cannot recover it. |
| Compatibility `.config` download | Treat the file as plaintext credentials. |

Test [restore](docs/RECOVERY.md) on an isolated PBX first. Review schedules, automation, phone permissions and client URLs before enabling delivery. In 0.2.3-beta a native restore cannot enable the optional page or reopen a locally paused page. The signed installer controls which interfaces are installed.

## Protected runtime, installation and removal

Keep the [privileged installation files](docs/privileged-trust.md), publisher policy and recovery evidence under root control. If an upgrade stops, preserve the transaction directory, matching installer, signed package and any selected `sll-admin.html` asset. Follow the [recovery guide](docs/INSTALLER_OPERATIONS.md#interrupted-installations) before retrying. Never remove a ledger or disable signature checks to force an upgrade.

Standard uninstall retains private data and recovery material. Protect them until you have verified a restore and decided what to retain. Review the [uninstall options](INSTALL.md#uninstall) before purging anything.

## Delivery state, files and resources

Protect logs, audit records, custom tones and recordings. A provider acknowledgment or a software receipt cannot establish that someone heard, saw or acted on an alert. Verify [desktop readiness](docs/DESKTOP_READINESS.md) and test each destination in your environment.

## Labs and external qualification

Keep experimental integrations disabled until you have reviewed their permissions and tested their dependencies. [Enterprise operations](docs/ENTERPRISE_OPERATIONS.md) covers the additional trust and deployment requirements. The [qualification matrix](docs/QUALIFICATION_MATRIX.md) records the environments tested. Local tests provide no independent security certification.
