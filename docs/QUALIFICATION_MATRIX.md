# Qualification boundaries

## 0.2.6-beta (published)

[Signed release assets](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.2.6-beta) · [Installation requirements](../INSTALL.md#administration-modes)

The signed package was installed over 0.2.5-beta on a FreePBX 17 PBX. All 2,651 package files matched after installation. Doctor passed 16 of 16 checks twice. Both administration routes responded over HTTPS. Settings, phone history, recordings and scheduled jobs were preserved.

The isolated installation tests used Debian 12.15 amd64, Framework 17.0.35, Dashboard 17.0.5, Core 17.0.19, Backup 17.0.13, Recordings 17.0.6, Asterisk 20.7.0, Apache 2.4.72 and PHP 8.2.37. They covered switching administration modes, verifying a native backup, restoring it and completing the queued repair. Separate storage tests exhausted blocks and inodes, then verified a retry with history intact.

The build ran 492 fixture suites. Two needed separate checks for the timezone catalogue and trigger actions. Both passed in the supplementary tests. A paging test exposed a repeated Asterisk channel ID. The collector now requests a fresh list once. The failing case passed on replay.

A 48-hour simulated desktop workload recorded 18,000 receipts for 18,000 expected deliveries. The desktop tests covered the 1.0.17-beta client contract, reconnection and live paging. Test physical handset release, Windows playback, external delivery providers and the public HTTPS route at each site. A delivery receipt cannot establish that a person heard a page.

| Release file | SHA-256 |
| --- | --- |
| install_bootstrap.sh | `6396cb691cba8e35fc93430808cbfe9ff2de6f67d64c8ccd9d10837bba930114` |
| install_release.sh | `787c77ceb1d08ef30ff5974003eae27b84859bc3143cfc7925059072694caa8f` |
| slsmassnotifyserver-0.2.6-beta.tgz | `c90a51d022ec9a8c41da9963789687238d40a31d14a97059895dd2be6cfa96f0` |
| sll-admin.html | `22feaa7b87a67f758f4858eca6e781a88f3dd869f173ab3ddb87d83f25e505b4` |
| release-manifest.json | `29c30f4afd39a4b0032f77c346b2d4490ac683838d65f9edd8bc915dccb31167` |
| release-manifest.sig | `e7e9ab99d82332ebfee7cbc60bae93260f1b98a1bf42c0660e3cf4f3421ef291` |

## 0.2.5-beta (published)

[Signed release assets](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.2.5-beta) · [Installation requirements](../INSTALL.md#administration-modes)

The desktop tests cover opt-in, group membership, polling through PHP-FPM, live audio over HTTPS, hangup and expiry. A private Asterisk test checks which audio reaches listeners. Verify the microphone, network and speakers on each deployment. A software receipt cannot establish that someone heard a page.

The storage tests run the weather worker and media cleanup together. They check that a newly queued recording survives, that expired files can be removed and that a persistent or unreadable queue still raises a warning. Backup tests cover retained files, archive verification, recording limits and single-module restore.

The earlier 0.2.5-beta installation passed all 16 Doctor checks. The final package differs from that installation in the media cleanup helper and packaged changelog. The updated helper was tested in isolation. The installer, administration page and package identities below refer to the published files.

| Release file | SHA-256 |
| --- | --- |
| install_bootstrap.sh | `6396cb691cba8e35fc93430808cbfe9ff2de6f67d64c8ccd9d10837bba930114` |
| install_release.sh | `03cabe89ca390428e86e5552104ea36e22d37e697f8ea4a67914cd8cff4fecda` |
| slsmassnotifyserver-0.2.5-beta.tgz | `080647ff0bcd7d41632f7946de63eaba346c448f7e5076ccdbeaa422ff988e2c` |
| sll-admin.html | `22feaa7b87a67f758f4858eca6e781a88f3dd869f173ab3ddb87d83f25e505b4` |
| release-manifest.json | `14e857f5523b8b96fc2e18e5d7e2bc83e01e6c9cd368ea3d6ea5c2ffde31dcca` |
| release-manifest.sig | `4dddafc192864a95fa13d68104dbe145bc6a9755fe7ac8f1dd79bc3cd0c75685` |

## 0.2.4-beta (published)

[Signed release assets](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.2.4-beta) · [Installation requirements](../INSTALL.md#administration-modes)

The private Asterisk test calls the shortcut through the FreePBX internal includes. It checks that 2 cancels and that 1 during a three-second prompt queues one event. A private worker claims the event and checks the selected extension. The fixture verifies that the caller disconnected before dispatch, then sends audio back to that loopback extension and checks Asterisk playback. It uses no production trunks or handsets.

The incident editor test checks the saved audio mode and both tone fields. A private Asterisk registration checks the actual SIP NOTIFY body for one title and one message. Audio assembly checks the length of a single opening tone followed by one speech segment. The SIP capture cannot establish how a physical phone displays the message.

The trigger fixtures cover signed sensor and panic requests, emergency-call observations and CAP feeds. A private PHP worker submits generated commands to local BrightSign and PATLITE test receivers and runs reviewed scripts. A disposable networkless Debian guest checks restricted Bash and Node.js execution. Physical devices and the site's external providers still require local acceptance.

Chromium checks all four source editors, all three action editors, one-time enrollment, drill previews and coordination settings. The CAP export checks parse downloaded XML and pass alerts, updates and cancellations through the input parser. These checks do not qualify an external warning authority or remove the Enterprise Labs restrictions.

The isolated build passed 486 suites. The restricted-script case ran in a separate guest with bubblewrap, and the host timezone catalogue was checked separately. A private upgrade from an earlier 0.2.4-beta build preserved settings, recordings, history and scheduled jobs. All 2,643 module files and 98 runtime files matched the signed package. Doctor passed 16 checks. Another 20 suites passed against isolated copies of the installed files.

| Release file | SHA-256 |
| --- | --- |
| install_bootstrap.sh | `6396cb691cba8e35fc93430808cbfe9ff2de6f67d64c8ccd9d10837bba930114` |
| install_release.sh | `75101ba7674d76b84b632b3f65153c3ee0913ec4732888e1f723d45b46113600` |
| slsmassnotifyserver-0.2.4-beta.tgz | `d861bfe991b939ba3a1c039b29b18a304636af93e001c5acc0951db3261feccd` |
| sll-admin.html | `22feaa7b87a67f758f4858eca6e781a88f3dd869f173ab3ddb87d83f25e505b4` |
| release-manifest.json | `118ddeaeb7868455778f2932b9548825f1b18b647e71670a8660ce6fa19ca610` |
| release-manifest.sig | `088ac06a94649f2aa608f4ef5f917b3cf3b6a420ced2925ad0722e2fc31f289d` |

## 0.2.3-beta (published)

[Signed release assets](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.2.3-beta) · [Installation requirements](../INSTALL.md#administration-modes)

- A disposable Debian 12.15 PBX with FreePBX Framework 17.0.35, Dashboard 17.0.5, Backup 17.0.13, Apache 2.4.72, PHP 8.2 and Asterisk 20.7.0 completed a signed upgrade from 0.2.0-beta. Checks covered Apache routes before and after activation, served PHP, desktop streaming and the phone collector.
- The proxy fixture included a host alias, both early header removals, unrelated reverse mappings and the operator portal. Seven required paths qualified in FreePBX mode and eight in Dedicated and Both.
- A forced activation failure restored the old installation, settings, phone history and scheduled jobs. FreePBX kept its Apply Config reminder. Review pending changes before applying them.
- FreePBX single-module backups from both builds restored successfully. The documented repair step completed, the local page pause survived and Control API access remained disabled for administrator review.
- Browser checks covered 13 sections at six widths from 320 to 1440 pixels. The acceptance PBX passed all 16 Doctor checks and matched all 2,643 files in the signed module archive.
- The isolated build passed 486 suites. Supplemental runs covered optional speech and API schema fixtures. The optional restricted-script test skipped because the test kernel denied nested user namespaces. Verify delivery with the devices and providers at each site.

| Release file | SHA-256 |
| --- | --- |
| install_bootstrap.sh | `6396cb691cba8e35fc93430808cbfe9ff2de6f67d64c8ccd9d10837bba930114` |
| install_release.sh | `f7a8d8485e8a41452ef7e4f37897ce312b3602b10550c4e7fcdcbbb156c7af07` |
| slsmassnotifyserver-0.2.3-beta.tgz | `a574a0d631682ba64513cd74753de45e2e5c48eb6aa85bf794837cd6ef83fba9` |
| sll-admin.html | `22feaa7b87a67f758f4858eca6e781a88f3dd869f173ab3ddb87d83f25e505b4` |
| release-manifest.json | `a36d1887440967b82312e0a71dc5e4a90a6876cf3efac1614052f6a234ae490b` |
| release-manifest.sig | `72b4930c8ff92f4cc90a1295e2d25223a20df28f4733b4dd4e81444915b67e78` |

## 0.2.2-beta (published)

The installer’s Apache route checks passed on isolated HTTP and HTTPS virtual hosts with the PBX hostname as an alias, proxy host preservation and client-certificate header cleanup. A route with an explicit access denial remained ineligible.

Six focused installer and recovery suites passed 236 tests covering generated-media permissions, existing images, native FreePBX ownership resets and interrupted rollback. An isolated Asterisk 22.12.0 sent complete text and image SIP NOTIFY bodies to a simulated Yealink T85W. The receiver retrieved a 480 × 272 PNG. Physical handset display and audio playback still require an endpoint test.

Two deterministic builds reproduced the package below. All 2,624 packaged files matched the source. [Signed release assets](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.2.2-beta).

| Release file | SHA-256 |
| --- | --- |
| install_bootstrap.sh | `4cb772cb82f3c2c7ce7754efcc25d3cf265ce50b388b3f00b5dd042a05b20aa1` |
| install_release.sh | `ff3a15793037afe6d3929cc1137301dc46c1b4627c9ebe41ed85843f15a08d25` |
| slsmassnotifyserver-0.2.2-beta.tgz | `a134cebb1188acde6919539bba61321f418f590394e3df38eca411f26dc34b10` |

## 0.2.1-beta

The published package passed its upgrade from 0.2.0-beta and all 16 installation health checks on the acceptance PBX. Disposable FreePBX 17 systems covered fresh installation, custom admin ports, offline recovery after a power cut, and uninstall. The isolated build ran 485 suites. The [installer audit](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/blob/f9c430a6d1915053f8b576fb676dad5ec190e150/docs/INSTALLER_0.2.1_AUDIT.md) records conditional skips, hardware coverage and site limitations.

| Release file | SHA-256 |
| --- | --- |
| install_bootstrap.sh | `4cb772cb82f3c2c7ce7754efcc25d3cf265ce50b388b3f00b5dd042a05b20aa1` |
| install_release.sh | `ddeb8ec51466bef2b11d67cd852b79d82a2ef16a366d070feadfc4467bb19435` |
| release-manifest.json | `9b9721fc30c60ca1d24698135cd20bb47d1f18e902fb54057ffd9c90b9935f42` |
| release-manifest.sig | `4a33228c9dc512fc19b7aff615c3e6be40aeb263ef99d50760b5571e326b2e3d` |
| slsmassnotifyserver-0.2.1-beta.tgz | `845ab33c2b1147289d66c6c5242389961479c0b7d460192c3ee3bd98fd5017dc` |

## Published 0.2.0-beta

The published `0.2.0-beta` release is tagged `v0.2.0-beta` at source commit `7a3e57c91ef8fc1be409311f64d58aa7c4dff56f`. All 482 registered regression suites passed. The isolated build reproduced the exact signed package installed on the test PBX. [Release assets](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.2.0-beta).

| Artifact | SHA-256 |
| --- | --- |
| Bootstrap | `4cb772cb82f3c2c7ce7754efcc25d3cf265ce50b388b3f00b5dd042a05b20aa1` |
| Installer | `a8a5b30df5859a08c4ac3e36f7896abf9a585f929acba6c9e77926a889811d23` |
| Package | `0def77274d45beae009e09aeea45271baa50bd64637019b6a5fa2da34114b693` |
| Manifest | `a143eabade7fa40c3de6a225330a5f7bb2e8b546e69cd7ceaa72233dc8637157` |
| Manifest signature | `ae51e45da060b09c3d6e681440f2b4c1ca63a4b666637781ad3a92a4410cc481` |

The native upgrade from 0.1.9-beta completed on FreePBX 17 with Framework 17.0.34, Dashboard 17.0.5 and Apache serving both mod_php and PHP-FPM. Recovery preserved all 12 baseline phone-history records before the final upgrade. The installed release passed all 16 health checks. The Framework, Dashboard and SLL module signatures verified. Both the Framework menu warning and previous installation-failure notice cleared. The configuration and encryption key matched the preinstall copies, all five scheduled jobs were present once, and AMI listened on loopback.

Chromium loaded all 13 local stylesheets and 13 local scripts on the administrator login page. Browser fixtures exercised the Weather form and Dashboard layout. Phone image fixtures rendered PNG and XML. Physical handset audio and image delivery require a device test. Other FreePBX layouts, remote providers and long-running workloads require their own validation.

## Published reserved-tag 0.1.9-beta correction — 2026-11-04

The naming correction retains the tested MFA/history recovery logic. It does not reset replay counters, credentials, keys or operational history. New signed artifacts bind lowercase `release-0.1.9-beta`; historical uppercase assets have the same module-version/package filename but different signed bytes. The updater's version-equality/downgrade protections remain unchanged; the explicit authenticated installer performed the marked-VM naming correction.

Source freeze `ec07a0d3541d246684fda8215b6b5cc14f9e199991a4a354d3b097d1d4617252` contains 3123 files. Release commit: `8d5f8069328768e4292bb0435265e255bad250aa`. The complete 424/424 isolated suite gate, required browser/schema checks and official package reproduction matched the new signed artifacts.

| Exact L native scenario | Observed result |
| --- | --- |
| `fresh-install-019` | Passed with 16/16 doctor checks. |
| `authenticated-version-correction-fpm-019` | Passed with 16/16 doctor checks. |

Fresh installation began with absent module/configuration/pending/history and zero native module rows. The second case began with the old 0.1.10 handler actually warmed and cached under PHP-FPM/HTTPS8443 with timestamp validation disabled, then served 0.1.9 after explicit authenticated installation. Active/pending settings, MFA state, key metadata, retained history, unrelated cron/native state and Asterisk process identity were preserved; only source-bounded native cron regeneration is admitted. These are two disposable profiles, not an independent installation of 0.1.9 on the user's target. No notifications were sent, no production PBX was changed by qualification, and the qualification VM was cleanly stopped.

| L artifact | SHA-256 |
| --- | --- |
| Package | `ce98a543248bafbd1788ef0fa8b9549206802ca99280bcc79d640bc65f9a7b70` |
| Installer | `f59231567c08247e43186adf09bd4cc2388d596a46fa29c567f0495b246fdb12` |
| Manifest | `acfdc40a3f649a0aaacdb6bbff4ea38cc93dc4c490b314c69930acfb29150479` |
| Manifest signature | `4311c281c99a45fd42d79535fb6d2436c8291615c8899be5b33195861f1d57fe` |

All 9 public assets were read back without GitHub download authentication; tagged bootstrap/installer bytes and the real bootstrap downloader/signature verifier matched without installing. All 4 package/installer/manifest/signature provenance policies matched the exact tag/source/signer commit and hosted runner. Required main/tag validation, tag sensor compilation and release provenance workflows succeeded. [Published release](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/release-0.1.9-beta).

The immutable tag and signed package retain their prepublication documentation snapshot. This published-status update belongs to a separate main documentation commit; it changes no runtime or release bytes and does not move the tag.

## Historical K — unpublished lower-v candidate

K passed the full 424-suite gate and a fresh installation with 16/16 doctor checks. Publication did not occur because immutable tag history blocked recreating v0.1.9-beta and the legacy slsmassnotifyserver-0.1.9-beta name. These exact K results are archived separately and are not L qualification. L retains software version 0.1.9-beta and uses the reserved release-0.1.9-beta alias; its completed full gate and fresh/FPM cases are recorded in the L section above.

## Withdrawals and reported actual target

The uppercase V0.1.9-beta release/downloads were withdrawn on 2026-11-03. The v0.1.10-beta release/downloads were withdrawn on 2026-11-04 because that version was outside the user's required version. Their immutable tags/source remain historical evidence and must not be reused or moved.

The user subsequently reported that 0.1.10-beta installed successfully: committed exit 0, 16 doctor checks passed, MFA/settings/keys preserved, signatures valid, five managed cron jobs, 92 endpoints and healthy SSE. The administrator explicitly accepted the 21 missing history records. This is a user-reported target result, not an independently repeated target qualification or proof of expiry. The new 0.1.9-beta naming correction has not yet been tested on that target. Ordinary unknown loss on another transaction still refuses until its own matching evidence or valid explicit decision exists. An accepted loss is not a reconstructed ledger or proof of expiry.

## Historical withdrawn J — 0.1.10-beta, 2026-11-04

J was published with immutable tag v0.1.10-beta and verified public downloads/provenance before withdrawal for the version correction. The exact source/commit, hashes and bounded observed results below remain historical evidence only. They are not qualification of candidate K or permission to use withdrawn downloads.

The earlier **207 focused cases across seven isolated suites passed** through the official namespace wrapper. The subsequent exact-release gate passed **424/424 independent isolated suites**, including required browser/UI and schema validation. The official archive reproduced the signed J package. Source freeze `fb3da7bd27f90e3a88db3b17cc65af4bf9bfb92ba28014c0a8e0a119abc39d8e` contains 3123 files; release commit `b3fbafc2d9304732f45643d5892b7cebdc83931e`, immutable tag `v0.1.10-beta`.

Future installer writes retain exact ciphertext before publishing a hash intention. Durable separate root-private targets and transaction-bound MFA receipts preserve only proved monotonic TOTP counters and associated revisions, together with original configuration/intention/carrier evidence. Unresolved immediate-settings transactions, divergent staged operator policy, credential/recovery-code/passkey changes, malformed counters, unrelated revision changes and unproved legacy intermediate ciphertext remain conflicts.

| Exact-release native scenario | Observed result |
| --- | --- |
| `mfa-history-unapproved-refusal` | Passed. Unknown 21-row history loss: ordinary exit 4, review without acceptance, no MFA target or restoration. |
| `mfa-targets-power-loss` | Passed. Actual QEMU power loss after durable MFA targets, before active/pending restoration. |
| `mfa-recovery-after-new-login` | Passed. New PHP TOTP consumption after reboot; signed old-transaction rollback, latest MFA/pending/key preservation, old doctor 15/15 and replay rejection. |
| `mfa-upgrade-0110` | Passed. 0.1.8 to 0.1.10 upgrade over recovered MFA/pending/key/surviving-history state; actual new-generation authentication. |
| `mfa-unrelated-settings-refusal` | Passed. Unrelated configuration changes remain conflicts; no broad operator-section waiver. |
| `fresh-install-0110` | Passed. Fresh installation from the preserved truly absent-config/module/zero-ledger branch. |
| `lite-2gb-0110` | Passed. Actual 2 GiB Lite profile upgrade, with preserved configuration, pending state, keys and history. |
| `fpm-https8443-0110` | Passed. Native PHP-FPM over HTTPS 8443 with timestamp validation disabled; warmed old handler replaced and served new version verified. |
| `post-activation-rollback-0110` | Passed. Controlled post-activation exit 97, verified rollback and preserved MFA/pending/key/native state. |

The recovery fixture reproduced the old signed transaction with 22 baseline rows, 1 unchanged survivor and 21 unknown missing rows. Ordinary recovery first returned exit 4 before MFA-target preparation or configuration/runtime restoration. Supplying the fixture's **full matching 22-row backup** then established **21 expired** rows and zero unknown loss. An actual QEMU power loss occurred after durable target publication; after reboot and another real PHP TOTP login, ordinary signed recovery returned 0 and `rolled_back`. Latest active/pending MFA counters and revisions, every other setting, key bytes/metadata, the surviving closed row, original evidence and authenticated native state were preserved. Both consumed codes were rejected within their original valid windows, and the next actual code succeeded. The old generation passed 15/15 doctor checks; new-generation install/rollback cases require 16/16. No operational ledger replacement, key reset or history-loss approval was used.

Native Framework may regenerate only the two recognized native cron jobs' allowed schedules/positions; unrelated jobs and bytes/order remain protected. Root SLL maintenance/update jobs are restored only after verified rollback and must match their authenticated original approval. No notifications were sent and no production PBX was installed or repaired. The disposable VM was cleanly stopped after the complete matrix. Fresh, Lite and PHP-FPM/HTTPS tests are bounded native profiles, not a universal topology or every-crash-window guarantee.

| Published artifact | SHA-256 |
| --- | --- |
| Package | `ed167717198282349f89569f39bd7e6b08e3550e9ce8085072caee13d1858d6b` |
| Installer | `27a8a5eec07f5c8e21f8ceba8c1ab12edd39e07388bcc58d9ecf16fe6646a7e0` |
| Manifest | `b83fb63347d68a4226821def91032093abf94bdaf80568c7a771dfb0c412a177` |
| Manifest signature | `4161a68cf8897acf76abb4eebd90aad142d0fb53e7d155e92afbd46549ea9a9a` |

Public readback verified all 9 release assets without GitHub download authentication, matched tagged bootstrap/installer bytes and exercised the real bootstrap downloader/signature verifier without installation. All 4 package/installer/manifest/signature provenance policies matched this repository, tag, source/signer commit and GitHub-hosted runner; the exact release provenance workflow succeeded. Required exact main/tag validation and tag sensor compilation also passed. [Published release](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/releases/tag/v0.1.10-beta).

The immutable tag and signed package retain their original prepublication documentation snapshot. This published-status update belongs to a separate documentation commit on main; it does not change release bytes or move the tag.

At J qualification time, before the later user report, the actual target remained a separate unresolved history gate. The user-reported successful installation and explicit administrator acceptance are recorded above. The disposable matching-backup fixture did not authorize that acceptance or supply the actual target's missing records.

## Historical withdrawn H — 2026-11-03

H was published and its public downloads/provenance were verified before the release was withdrawn. The artifact identities and observed results remain below for evidence review; they do not authorize installation.

Candidate H corrects a real desktop-journal race exposed by G's second tag CI run. Lock ownership and recognized legacy permissions are normalized under the permanent exclusive lock, and the named inode and file safety are rechecked after acquisition. H includes new runtime bytes, installer/package pins, signed metadata and regression coverage; the earlier G release draft was not published.

H source freeze SHA-256: `245943efa556e8e073ef1ce3c6d9927e6726be72110a0ef7caa767b75030f97d`. The freeze contains 3,122 source files. H release commit: `babdb5230e2acdd2e4712063ad19ca77863c1885`; tag: `V0.1.9-beta`. All 3,122 committed and worktree source hashes matched this freeze, all six frozen/nine release asset hashes matched, the publisher signature verified and the deterministic package reproduced exactly. The earlier G commits are separate historical identities. The retained source tag and package are historical snapshots. Their signed bytes and prior public readback do not establish that recovery is suitable for the reported target; the release is now withdrawn.

| H artifact | SHA-256 |
| --- | --- |
| `slsmassnotifyserver-0.1.9-beta.tgz` | `c3086abf251ae5c400ee83b52dac42552a16c7ed8ac6df590a623962c0505dbb` |
| `install_release.sh` | `f367db706fea8c7ecc2983106a39192b07ef4713fd36885576e2b52ba18808ca` |
| `release-manifest.json` | `3118b362db7235abb30949d9c5a5829a1e543b892a73d26227db487796a5abe6` |
| `release-manifest.sig` | `4dc85eb1ecc8f283c96dc87b860e37226486c9bfe8d7d3f30dd85a8e47f86a4c` |
| `install_bootstrap.sh` | `bdf8e32e22a0baeed9a5764f0ade1f6a110fbde686cb8ea5f4f06a026ea1da75` |
| Offline release bundle | `fd46fbac1bff1448b5d808815c6f3f5ec73f37cb5dcdc47fb4b7267f4faa15be` |

These hashes identify H artifacts bound to the completed source, full-suite, native-delta and public-release checks. Publisher signature and established trust checks remain required on each target PBX. The bootstrap remains byte-identical to G.

| Historical H verification gate | Evidence before withdrawal |
| --- | --- |
| Full isolated suite, required browser/UI and schema checks | **Passed: 423/423 independent suites**, including required browser/UI and JSON-schema validation. The official archive matches signed package `c3086abf251ae5c400ee83b52dac42552a16c7ed8ac6df590a623962c0505dbb`. |
| Native install and rollback delta | **Passed: four cases**, covering post-activation rollback, ordinary Standard installation with pending settings, PHP-FPM/HTTPS 8443 and Lite over preserved settings. All four passed 16/16 doctor checks. |
| Installed desktop-journal stress | **Passed: three service-account profiles** — Standard, PHP-FPM/HTTPS 8443 and nominal 2 GiB Lite. These are bounded journal-concurrency checks, not sustained delivery or PBX-load certification. |
| H committed source and artifacts | **Verified.** Exact commit `babdb5230e2acdd2e4712063ad19ca77863c1885`, 3,122 source hashes, six frozen/nine release assets, publisher signature and deterministic package reproduction. |
| GitHub CI | **Passed.** Exact H commit passed [main validation](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/actions/runs/41612842592), [tag validation](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/actions/runs/41612842602) and [sensor compilation](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/actions/runs/41612842525). |
| Public release and bootstrap | **Historically verified, now withdrawn.** Before removal, all nine assets downloaded without GitHub authentication and matched H hashes. The bootstrap authenticated its manifest/installer without executing an installation. |
| Artifact provenance | **Verified.** All four package/manifest/signature/installer policies bound the exact H tag, source and signer commits to the [GitHub-hosted release workflow](https://github.com/vipgabe09267/SouthlandLabs_Mass_Notify_server/actions/runs/41615979149). |

The H rollback case deliberately exited 97 after activation and returned `rolled_back`; the other three installations exited 0 and committed. All four preserved active configuration bytes, present pending configuration bytes/captured metadata, keys and retained closed phone-history rows, with unchanged boot and Asterisk process identity. Native Framework regenerated only the two recognized cron jobs' valid schedules/positions; unrelated bytes and their relative order stayed exact. No production notifications were sent, and the disposable VM was cleanly stopped afterward.

On each installed journal profile, eight `asterisk` writers performed four appends each: 32 exact events in a fresh journal and 32 with a legacy `0644` lock. A separate controlled stale-snapshot interleaving with a real locked peer produced one exact event. Final journal/lock modes were `0640`, and existing lock inodes were preserved. Native legacy fixtures were owned by `asterisk`; these cases do not establish native root-owned-lock migration coverage. The installed H runtime ran in private workspaces with read-only operational data, isolated loopback networking and forbidden socket/subprocess transports; no delivery entry points were called.

These H results are a bounded delta following the journal correction. They do not repeat G's entire 18-record native matrix or its 360 focused follow-up tests; fresh crash recovery, source Asterisk and unsupported-CPU cases below remain historical G evidence.

H full-suite skips remain declared: the host timezone catalogue was unavailable; mocked timezone validation and rollback ran, and fixture-specific unittest skips remain in the complete log. This is not a zero-skips claim. Full-gate log SHA-256: `2f212afb0b2f6f21377f715a0ab7769f2472163cf4331f532ad3bbd407e5fdc5`.

The supported adapter is Debian 12 / FreePBX 17 / amd64 / CPython 3.11, standard FreePBX paths and the `asterisk` service account. Reviewed native prerequisite floors are Framework 17.0.33, Dashboard 17.0.5, Backup 17.0.13 and Recordings 17.0.6. Standard requires two effective cores and nominal 4 GiB RAM. Explicit Lite requires two cores and nominal 2 GiB, caps desktops and phone contacts at 25 each, and excludes Enterprise Labs/SSO. Every available CPU must expose x86-64-v2; AVX is optional.

## Historical candidate G — 2026-11-02

The following local results apply to G package `63def4495d03d0e8dc41bafd4ca04e9a4d954c3e60f6582d2d86c8d8a7cb28f0`. A subsequent tag CI run exposed the real desktop-journal race, so G was not published. These historical results are not a complete H native rerun or an H qualification claim.

- **423/423 independent isolated suites passed**, including required browser/UI and JSON-schema validation. The full log retains namespace timezone-catalogue and fixture-specific skips; this is not a zero-skips claim.
- **18 recorded native scenarios passed** in disposable FreePBX VMs. These include expected refusals and related scenario observations; they are not 18 independent complete installations.
- **360 targeted follow-up tests passed**, including the exact 22-to-19 closed-batch expiry regression and a protected counter beside a real failed transaction. All 3,122 frozen source hashes remained unchanged; the deterministic G package, publisher signature and offline bundle matched.

| Historical G native scenario group | Observed result and boundary |
| --- | --- |
| Fresh install and retained-config reinstall | Ordinary signed installation completed with 16/16 doctor checks. Fresh setup created its four required factory recording rows; retained encrypted configuration survived the reinstall after the historical F rollback. |
| 0.1.8 upgrade and controlled rollback | Upgrade completed with 16/16 checks and the exact factory-branding migration. Injected post-activation exit 97 restored active/pending settings, keys, closed history and native state. |
| Fresh interrupted before ledger creation | Installer process-group SIGKILL after durable activation; ordinary recovery returned `rolled_back`, preserving prior configuration/ledger absence and the existing keyring alongside native state and signed originals. |
| Abrupt QEMU stop and reboot | QEMU SIGKILL 0.554 seconds after the armed report; ordinary recovery on the same disk after a different boot returned `rolled_back`. One selected virtual-machine boundary was tested, not physical-host power loss or every crash window. |
| Legacy hash-only history | Six negative/review attempts preserved unknown loss. Partial matching proof still blocked; complete protected evidence verified 16 expired records and restored the old release with 15/15 doctor checks. A separate synthetic administrator decision accepted 16 unverified losses; it did not classify them as verified expiry. |
| Actual Lite resource admission | At nominal 2 GiB, two CPUs and no swap, unattended default, explicit Standard and interactive No all refused before protected mutation. Guest cron was briefly quiescent for exact metadata comparison, then restored before ordinary Lite installation, which passed 16/16 checks. |
| Preserved Lite uninstall/reinstall | Signed removal and reinstall preserved active settings, an actual pending file, key bytes and captured metadata, plus six closed history rows. Pending contained the same valid encrypted values as active, not divergent staged values. Whole-ledger bytes changed with collector bookkeeping. |
| PHP-FPM and HTTPS 8443 | Native PHP-FPM 8.2.35 with ionCube and timestamp checks disabled; ports 80/443 closed. Actual cached content A with disk content B became B after ordinary repair without manual flushing. Existing canonical site, hostname binding, configuration, keys, boot and Asterisk PID were preserved; 16/16 doctor checks passed. FPM reload can close active requests. |
| Source Asterisk 20.7 without AVX | Actual Nehalem CPU met v2 without AVX. Repair passed 16/16 checks and preserved all 302 coherent loaded-build files, binary/module inventory and package database. Native packaged Asterisk 22 was also exercised by the matrix. |
| Unsupported CPU | Actual kvm64 missing required v2 features refused with exit 3 before downstream mutation or NumPy/ONNX/Piper import. The guest scheduler was quiescent only for exact metadata comparison. |

Native Framework reload intentionally regenerates schedules and entry positions for exactly one each of `/usr/sbin/fwconsole util cleanplaybackcache -q` and `[ -e /usr/sbin/fwconsole ] && /usr/sbin/fwconsole ma listonline --sendemail -q > /dev/null 2>&1`. Under the unchanged, read-only-captured default policy, cleanup allows hour 0–5 with its other four fields `*`; the updater allows minute 0–59, hour 8–11, day/month `*` and Saturday. Qualification retained raw crons and explicitly recorded only those valid schedule/position changes; all unknown/admin bytes and their relative order remained strict. Complete crontabs are not claimed byte-identical across reload. FreePBX Module Admin disable is not a verified notification pause control: use `sudo slsconsole stop` and verify admission state before maintenance. The native cron semaphore coordinates participating writers; crontab has no atomic compare-and-swap against direct administrator writes.

Actual kernel cgroup calculations covered ordinary v2, remounted namespace and bind-root topologies in earlier candidate C. The complete resource helper is byte-identical in G. This is bounded component evidence, not a complete G installation under each constrained resource topology.

The protected `transaction-sequence` file is a counter, never a recovery directory. A real failed transaction beside it still requires recovery. Hash-only history cannot prove why records are missing: matching protected evidence or a separate explicit transaction/artifact-bound administrator decision is required. These historical G tests did not recover the actual LiteNet transaction. At the time of those historical G tests the reported target remained blocked. Later user-reported success and administrator acceptance are recorded above; the historical test results are not relabeled.

No production installation or real notifications occurred during qualification. There is no universal-layout, other-OS/architecture, sustained PBX/fleet load, physical handset/provider delivery or every-crash-window claim. Each target PBX still needs read-only inspection, `slsconsole doctor --json` and its own endpoint/provider acceptance.

## Historical qualification records

The following dated records describe earlier candidates and fixtures. Their successes do not replace the exact-release matrix above.

## Native installer incident qualification — 2026-11-01

The incident review used disposable Debian 12 / FreePBX 17 VMs with native
Manager/Core/Dashboard modules, MariaDB, Apache, Asterisk and the SLL collector.
No production configuration was copied into them. All phone endpoints and calls
were synthetic; no physical phones or external notification providers were used.

| Scenario | Observed result |
| --- | --- |
| Withdrawn installer, populated history, 0.1.8 upgrade | Reproduced the exact failure: 22 closed batches became 19; three disappeared and none of the retained records changed. Activation and endpoint/SSE checks passed before history verification and rollback failed. |
| Recovery of that existing failed transaction | New authenticated carrier recovered the same transaction with matching protected pre-upgrade retention proof. Old module, settings, keyring and native registrations were restored; the 19 retained records were unchanged and the two root jobs returned. No ledger rewind or reset. Missing proof refused safely and kept jobs disabled. |
| Upgrade across real retention expiry | A live collector write completed during the install lease while pruning was deferred. The exact retained rows passed final comparison; ordinary pruning resumed after lease release. |
| Failure after activation across real expiry | Controlled exit 97 rolled back successfully, with original settings/keyring/native rows and nonexpired history preserved. |
| Actual abrupt VM power loss after activation | New module-filesystem recovery anchor stayed root-private across native FreePBX startup. Authenticated recovery completed from the existing transaction after reboot. |
| Legacy public-sibling backup after native startup ownership changes | Original protected module approval was checked before resealing the recognized legacy backup; the same failed transaction recovered. Changed or unknown backup contents remain rejected. |
| Repeated same-version repair | Three consecutive complete Apache repairs passed, preserving settings, keyring, closed history and Asterisk PID. |
| PHP-FPM 8.2 with opcode timestamp checks disabled | Upgrade, repair and existing-transaction recovery passed after correcting the disposable FPM fixture's missing native ionCube configuration. Earlier API/history results did not establish GUI health for that incomplete fixture. |
| FreePBX HTTP 200 loader failure | Exact signed installer refused the native ionCube error before creating a transaction or changing code, settings, keyring, history or root jobs. Corrected FPM passed the added GUI health check. |
| HTTPS 8443 only, literal and wildcard ServerAlias | Signed repair and desktop authentication/SSE checks passed with ports 80/443 closed. Credential probes remained bound to the native local virtual host. |
| Boot-mounted 64 MiB noexec/nosuid/nodev /tmp | An earlier candidate completed installation through /var/tmp, but the combined smoke test exposed an insufficient runtime speech reserve. The patched signed installer now refuses this mount before mutation with a specific runtime-audio diagnostic. A separate incorrectly mounted PrivateTmp fixture was recovered after correcting the VM boot mount. |
| Native Asterisk 20.21 and 22.11 | Native installation checks passed on both. Asterisk 20 repair preserved an unrelated private Local call. Missing res_pjsip_notify was restored from the exact installed-version provider package without starting the inactive independent Asterisk service or changing the running daemon PID. |
| Lite upgrade at nominal 2 GiB, no swap | Native upgrade passed. Unattended default, explicit Standard and interactive No all refused without changing settings, keys, module, transaction inventory or root jobs. |
| Native Lite browser | Setup, capacity warning and Enterprise Labs denial checked through actual FreePBX login. UI showed the 25/25 hard limits and unavailable Labs/SSO, with no console errors or horizontal overflow at the tested desktop size. |
| Lite uninstall and preserved-data reinstall | Uninstall preserved encrypted settings, keyring and phone history and left FreePBX/Asterisk running; reinstall preserved the settings bytes and restored two root jobs. |
| Explicit purge followed by cold fresh Lite install | After the 64 MiB admission refusal, a fresh signed install on a 256 MiB noexec /tmp mount rebuilt pinned speech dependencies/voices and passed all 16 checks as the PBX identity. The VM retained two CPUs, nominal 2 GiB RAM and no swap. |
| Bounded combined Lite workload | 25 unique authenticated idle-poll clients, six five-second waves (150 polls), CPU speech to a private WAV and one private Local-only Asterisk call. Poll p95 42.1 ms/max 59.4 ms; available RAM stayed above 910.9 MiB, no kernel OOM events, valid 31.89-second WAV, call preserved then removed. Settings were restored byte-for-byte; no physical/provider notifications. This 25-second smoke is not sustained load certification. |

An early Lite browser pass exposed a root-only generated Python cache that broke
the PBX account's resource check. A regression reproduced it; optional voice
selection now suppresses bytecode generation. Authenticated repair quarantines
the old cache with its review evidence instead of widening its permissions. The native repair passed the actual PBX-account resource check afterward. Root-run doctor now also measures resources as the PBX account, so root traversal authority cannot hide a runtime permission problem.

Historical scenario evidence is retained separately from the public source tree.
Qualification of earlier candidates is recorded by scenario; it does not imply
every discarded candidate passed the complete gate. The subsequently published
H correction is now withdrawn; its earlier local and public checks do not
qualify a replacement release or the reported actual LiteNet recovery.

## Local browser qualification — 2026-10-17

All six browser suites ran with the pinned Playwright/Chromium runtime in private
mount, network and PID namespaces. They covered subscriber-worker CSP, separate
IdP navigation, operator and Labs screens, calendars and recordings, per-admin
beta warnings, 1,000 scheduled browser recipients and voicemail controls.
Desktop and mobile layout assertions passed. The tests used synthetic settings
and inert transports; they did not change the PBX or contact real providers.

The first run exposed two fixture setup errors: an advertised SSO callback that
did not match the private HTTPS origin, and a calendar-name test whose parent
editor was closed. Both fixtures were corrected and passed. Production origin
checks and text escaping were retained.

The SSO fixture also releases its private mounts before later suites. The
35-case legacy-permission suite, including native FreePBX permission handling,
then passed without skips. Missing browser dependencies fail all required
browser gates, including voicemail controls.

## Installer profiles

| Condition | Admission and evidence |
| --- | --- |
| Debian 12 / FreePBX 17 / amd64 / CPython 3.11 | Supported adapter, standard paths and `asterisk` runtime identity. |
| Apache PHP / PHP-FPM | Served extensions and routes inspected. Native FPM VM upgrades/repairs/recovery and actual browser login were exercised with timestamp checks disabled, along with isolated active-request checks. FPM can close active web connections during reload; uninterrupted requests are not guaranteed. |
| Forwarded HTTPS ports / proxies / IPv6 | Explicit advertised ports retained; trusted-proxy policy and TLS authority checks enforced. |
| Split filesystems / tmpfs | Free space and inodes checked on actual destination filesystems; unsuitable persistent storage rejected. |
| Containers / cgroups | Effective resource limits measured; namespaces and atomic replacement capabilities required. |
| Standard / Lite resources | Standard keeps the 4 GiB baseline. Lite is offered with explicit consent only below the Standard RAM baseline; it requires two effective cores and nominal 2 GiB, caps capacity at 25 desktops/25 phone contacts, binds runtime concurrency and disables Enterprise Labs/SSO. Neither profile is load certification; full target-PBX acceptance remains required. |
| Asterisk includes / explicit loading | Includes and templates parsed without executing `#exec`; unavailable or excluded providers rejected. |
| Recognized legacy permissions | Exact known ownership, type, links, size and modes checked before recovery; unknown changes require review. |
| Standard FreePBX web modes | Root/Asterisk-owned integration files with the Asterisk group retain `0775/0664` modes in static snapshots and rollback. Root runtime stays private; foreign groups and world writes are rejected. Read-only inspection covers the complete static inventory. |
| Fresh / 0.1.4 / 0.1.5 / 0.1.6 / 0.1.7 / 0.1.8 / 0.1.9 baselines | Native incident VMs covered 0.1.8 upgrades, failed 0.1.9 transaction recovery and corrected-candidate repairs. Older inputs have fixture/controller support only; a complete historical-version VM matrix has not run. |
| Other OS, architecture, paths or identity | Unqualified. Unknown executable layouts are not automatically adopted. |

Use `sudo slsconsole doctor --json` for read-only prerequisites, release identity
and recovery locations. Use authenticated installer `--inspect` for upgrade
inventories. Repair is a separate explicit action.

## Delivery and integrations

| Integration | Local checks | External acceptance still required |
| --- | --- | --- |
| Desktop polling / SSE | Private Apache HTTPS, enrollment authorization, receipts, bursts, revocation, heartbeat and disconnect cleanup. | Public-edge routing, current app and sustained full deployment capacity. |
| Phones / voicemail | Private Asterisk, AMI admission/outcomes, vendor payloads and dialplan fixtures. | Each handset/firmware, full playback, auto-answer and mailbox delivery. |
| External calls | Routing, answer-gated playback, admission and receipt fixtures. | Carrier, selected trunk/DID, audio quality and keypad behavior. |
| Postfix email | Bounded admission, initialization recovery and failure fixtures. | Relay configuration and actual inbox receipt. |
| Twilio / Telnyx SMS/MMS | Request/response, signed callbacks, STOP, consent and spending fixtures. | Provisioning, approved sender and live handset/opt-out round trip. |
| BulkVS SMS/MMS | Outbound requests, diagnostics and API acceptance fixtures. | Live routing and provider-managed opt-outs. Authenticated inbound callbacks remain unsupported; unsigned callbacks are rejected. |
| OIDC / SAML — Labs | Assertions, state/replay, revocation, browser redirect and local TOTP flow. | Configured IdP, tenant policy and recovery process. |
| Browser subscribers — Labs | Proof, audience authorization, push deduplication and actual worker registration under CSP. | Push service, permissions, expiry and device display. |
| Speakers / access control — Labs | Bounded adapters, capabilities, claims, failures and uncertain outcomes. | Exact API/firmware and physical effects. HTTP acceptance does not prove playback or door state. |
| Zoom / Google Meet / Webex — Labs | OAuth, refresh, idempotency and callbacks. | Credentials, tenant permissions and actual meeting lifecycle. |
| Failover / remote sites — Labs | Lease, witness, replay, mirror and local delivery fixtures. | Separate PBXs, partitions, power loss, fencing and recovery. Experimental failover must not be used on production servers. |
| Sensors — Labs | Signed source admission, pending/expiry handling and local SDK compilation for ESP32, MKR WiFi 1010 and Nano 33 IoT. | Flash/power-loss, clock/TLS and isolated-contact hardware trials. |
| CAP / IPAWS — Labs | XML bounds, selected-language context, identity, expiry and cancellation. | Reviewed feeds, authorization and actual public-warning bridge. |

Restricted operators and named API senders may target only their explicitly
permitted browser subscribers and connectors. Saved audiences retain enrollment
and configuration bindings; queued jobs recheck current permission and identity.
Existing operator accounts receive no implicit grants. Incident language cohorts
and scheduled delivery preserve these recipients. Existing announcement and
desktop schemas remain compatible.

Native FreePBX archives contain recovery keys: protect the complete archive with
FreePBX encryption and restricted storage. Operational snapshots preflight size
and stream within fixed bounds. Oversized or unfinished journals fail clearly
without omitting evidence.

## 0.1.8 qualification boundary

The October 23 private Chromium checks also exercised the actual browser-display
PHP page and CSP, authenticated and legacy image downloads, absolute expiry,
calendar month/week/list edits, save-state cancellation, 320-pixel layouts and
200/400-percent CSS zoom. These checks do not replace an assistive-technology or
physical-device acceptance review.

| Area | Source/private-fixture evidence | Acceptance still required |
| --- | --- | --- |
| Desktop polling | Two-worker private FPM, 25/100/250/500/1,000 unique five-second clients, same public IP; cursor bursts, current authority and control-probe latency | Sustained actual FreePBX dashboard, calls and storage workload on each supported host |
| Passkeys | Real library signatures, origin/RP/UV/challenge/revocation and private HTTP login cases | Physical authenticators and chosen browser/platform |
| Optional regional voices | Pinned native CPU synthesis to private audio files; duration and nonzero sample checks | Local pronunciation and handset/gateway playback quality |
| Radio | Profile authorization, immutable bindings, complete-audio rejection, existing phone admission | Real SIP gateway/PTT/RF/channel release and legal authorization |
| Cloud directories/collaboration | Bounded payload, TLS, paging and reviewed-import fixtures | Credentialed tenant/provider behavior, quotas and key rollover |
| Restricted scripts | No-fallback admission, command/mount/resource validation | This host denies unprivileged user namespaces; positive execution remains unqualified. Requires target-host kernel/bubblewrap acceptance; not arbitrary-code certification |
| Browser | Event-bound proofs, live-only display, revocation and private JavaScript/HTTP tests | Actual browser push-service delivery and visual accessibility with assistive technology |
| Full installer lifecycle | Independent failure, trust, rollback, legacy-mode and filesystem fixtures; disposable VM workflow included | Every historical upgrade baseline and target-host acceptance beyond the native incident cases above |
| Paired-host failover, door control, public origination | Existing disabled Labs contracts and danger acknowledgments | Hardware/provider credentials, partitions, fencing and local recovery; do not use in production |

The repeated fleet fixture used six five-second polling waves per tier. Its
1,000-client sample measured about 399 ms poll p95 and 380 ms concurrent
control-probe p95. Summed worker RSS was about 101 MiB and CPU approached two
cores. State used private tmpfs and FastCGI sockets, without the production TLS
route or a real PBX workload; shared pages can be counted twice in summed RSS.
These short measurements establish neither physical-storage throughput nor a
complete PBX resource recommendation. All external acceptance rows remain open.

Manual review claims can be checked with
`python3 tools/check_audit_ledger.py /path/to/review-ledger.json --root /path/to/source`.
It rejects pending passes and changed source hashes; it never marks a review
complete. A passing ledger covers only its declared inventory, not an unlisted
file or every possible defect. Retain inherited open reviews separately.
