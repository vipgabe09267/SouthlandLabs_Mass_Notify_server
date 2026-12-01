# SLL Mass Notify Server 0.2.1-beta installer audit

**The designated PBX passed the owner’s final acceptance test for 0.2.1-beta.** Its package SHA-256 is `845ab33c2b1147289d66c6c5242389961479c0b7d460192c3ee3bd98fd5017dc`.

| Verification on the final signed package | Observed result |
| --- | --- |
| Designated PBX | Upgrade from 0.2.0-beta committed in 223.75 seconds. All 16 health checks passed. SLL, Dashboard and Framework signatures verified. |
| Existing PBX data | Settings, encryption keys, retained phone history, 17 native recording rows and 16 audio files verified. All five managed schedules and independent cron entries verified. AMI listens only on loopback. |
| Official open-source-only FreePBX | Fresh install committed in 324.35 seconds. Default uninstall exited zero and preserved the seeded history. The clean vendor snapshot included the static admin error policy. |
| Offline upgrade recovery | After a VM power cut, the previous 0.2.0-beta passed 16 checks. A signed retry committed in 344.26 seconds and passed 16 checks. Three seeded phone batches and four recording rows survived. The VM and its transfer cache were removed. |
| Release build and storage errors | All 485 registered suites passed. Two suites had conditional skips listed in the matrix. The build independently reproduced the signed package. The signed journal writer recovered from block and inode exhaustion at ten stages. |

The first independent check omitted the saved Public PBX Host and reported 15 of 16 checks. With that hostname, the same signed Doctor identified the administrative route and passed all 16. FreePBX regenerated the scheduling times for its playback-cache cleanup and Saturday module-update check during reload. Reconstructing just those times reproduced the SHA-256 of the entire original independent Asterisk crontab. The root table and all unrelated Asterisk entries matched. The installer also rotated its oldest ordinary completion marker, dated October 24, under its twenty-marker retention policy. Every protected recovery record and all five closed phone batches remained present.

The six-service Sangoma reconstruction, stock vendor ISO, alternate HTTPS port and PHP-FPM installations have whole-PBX results on earlier signed candidates. The final package has direct route-fixture coverage and the native results above. The two other previously working customer PBXs and the original customer's full configuration were unavailable. The production check did not send a live notification to handsets. [Evidence by signed package](installer-0.2.1-qualification.json)

The previous candidate qualified the correct Apache listener, then its anonymous GET to `/admin/config.php` received HTTP 500. Changing only the User-Agent to `SLL-Mass-Notify-Installer` returned HTTP 200 and the FreePBX login form. Including or omitting the default port gave the same result. The signed correction returned the login form on both IPv4 and IPv6 as both the installer and service accounts. Its protected log records an actual HTTP 500 or 503 when a server error persists.

The anonymous checker, two diagnostic allowlists and the packaged changelog account for the four changed files in the signed archive. The standalone installer also pins the new package and reports those two HTTP errors. Release identity, rollback inputs, and all 2,618 packaged files were checked independently. [Machine-readable qualification](installer-0.2.1-qualification.json)

## Earlier route qualification on this PBX

RC24 stopped before activation on the designated PBX because it could not qualify the anonymous FreePBX administration page. No new installation journal was created and the existing version, settings, recordings, phone history, and five SLL schedules survived.

The live site scopes `ProxyErrorOverride On 500` and a quoted, static `ErrorDocument 500` message to administrative pages. RC25 recognizes that case for `/admin/config.php`. Local and external error-handler URLs, expressions, broader proxy overrides and access denials remain subject to the route checks. The preflight identifies the affected path and candidate ports in the protected log. The same native Apache capture yielded two qualified administrative routes with RC25 and zero with RC24. The six other inspected paths retained their previous results in both the existing and proposed configurations. [Qualification evidence](installer-0.2.1-qualification.json)

Apache applies an explicit proxy override list to those HTTP errors. An ErrorDocument can emit a literal message, evaluate an expression or route a request to another destination. The installer accepts only the bounded literal or default message for HTTP 500 on the administration check. [Apache proxy error handling](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html#proxyerroroverride) · [Apache ErrorDocument](https://httpd.apache.org/docs/2.4/mod/core.html#errordocument)

## RC24 laboratory results

The following results belong to the preceding signed candidate. The published 0.2.0-beta installer failed served PHP verification on ten attempts against the reconstructed Sangoma configuration. The signed candidate installed on that configuration in 375.81 seconds, committed, and passed all 16 installed health checks. The original customer's complete Apache configuration and failed transaction were unavailable. [Qualification results by package digest](installer-0.2.1-qualification.json)

A power cut while installing maintenance schedules exposed a rollback defect on RC23. Systemd retained a failed collector state after rollback removed its unit. RC24 restores the original inactive state and rereads it before completing rollback. The signed RC23 and RC24 packages contain the same 2,992 members. Only one of 2,618 regular files changed, in the recovery helper's `restore_services` method. The release installer's package digest changed accordingly. The report identifies eleven RC23 native results covering manual installation, active calls, Lite, backup, Repair and concurrent FreePBX operations. [Qualification evidence](installer-0.2.1-qualification.json)

| Signed RC24 check | Observed result |
| --- | --- |
| Reconstructed Sangoma administration on port 50121 | Four SLL route families selected only port 50121 on IPv4 and IPv6. Apache inferred the unnamed host's IPv4 identity and the saved SLL hostname differed. Ports 81, 82, 83, 84 and 6002 remained ineligible. |
| Vendor ISO, with System Admin | Fresh installs on the stock HTTP/HTTPS setup and the custom HTTPS port 5443 with PHP-FPM both committed and passed 16/16. The stock setup served four authenticated desktop streams. The FPM setup verified authenticated desktop polling over TLS. |
| Open-source-only FreePBX, without System Admin | Fresh installation committed in 275.05 seconds and passed 16/16. The default uninstall exited zero, preserved the three seeded closed phone batches and left the native FreePBX web interfaces healthy. |
| Upgrade from the published release | After a VM power cut during final upgrade verification, signed offline recovery restored 0.2.0-beta and its 16 healthy checks. The subsequent 0.2.1-beta upgrade committed in 322.13 seconds and passed 16/16. All three seeded phone batches, four recordings, and independent administrator cron entries survived. |
| Framework update, Repair and desktop removal | Native Module Admin updated Framework to 17.0.34. The queued Repair completed in 98.72 seconds and preserved the seeded history. Native desktop revocation and browser confirmation logic were exercised separately. |
| Interrupted recovery and exhausted storage | Real VM power cuts at cron installation and during rollback allowed recovery and a successful signed retry. Separate full-VM tests exhausted blocks at commit and inodes while recording rollback completion. In a capped filesystem, the signed transaction command also encountered both errors at ten journal stages. All 20 cases preserved the previous journal and recorded the intended phase on retry. |
| Reproducible signed package | All 485 registered suites passed in the final isolated build. Its package matched the publisher-signed archive byte for byte. Two conditional checks, the live timezone catalogue and restricted shell/Node execution, also ran separately on installed RC24. |

Two environment setup attempts are recorded. The official open-source-only FreePBX installer exited 123 while removing commercial modules before SLL had created a transaction. The same vendor command then succeeded. The first ISO setup failed to observe the new FPM listener immediately after Apache reloaded. The precise reason that first observation failed is unknown. The original sealed disk subsequently served the expected TLS and PHP configuration and the signed installation passed. [Per-attempt evidence](installer-0.2.1-qualification.json)

## Earlier candidate results

RC23 detects directory membership changes during a complete Composer review even when the filesystem timestamp stays the same. All 35 module trust tests passed. Two publisher signatures verified the candidate, and all 2,618 packaged files matched the independent frozen sources. [Qualification results by package digest](installer-0.2.1-qualification.json)

RC23 installed on the six-listener Sangoma reconstruction in 410.84 seconds and preserved all ten rollback journals. On a separate vendor ISO installation, the served PHP-FPM runtime used a verified TLS connection on port 5443. The desktop client authenticated and polled successfully. Both installations committed and passed all 16 health checks.

The independent manual Debian installation committed in 270.86 seconds and passed all 16 health checks. The stock vendor ISO committed in 569.67 seconds and served four authenticated desktop streams. The completed ISO and manual VMs and their installation media were removed. The full isolated build passed 485 registered suites and reproduced the signed package digest. Its two conditional skips have independent native coverage for the timezone catalogue and the restricted shell and Node workers.

The official `--opensourceonly` FreePBX installer initially exited 123 in the Oracle Connector uninstall hook, before SLL ran. The same official command succeeded on retry. On the resulting FreePBX 17 system without System Admin, RC23 installed in 382.42 seconds and passed all 16 health checks. Its default uninstall left both FreePBX web endpoints healthy and preserved configuration, keys, four recordings and three closed phone batches.

During a separate OSS upgrade, cutting VM power at final verification triggered offline recovery. The first recovery restored the previous files and journal. A missing dependency in the external test harness interrupted its health observation. A full repeat with the corrected harness restored 0.2.0-beta, passed all 16 checks, then upgraded successfully in 290.01 seconds. The recovery and upgrade both preserved independent cron entries and the seeded history. [Per-attempt evidence](installer-0.2.1-qualification.json)

Both local Asterisk channels stayed up through a native reload during a separate signed upgrade and cleared normally. A fresh Lite install with two vCPUs, 2 GiB of RAM and no AVX passed all 16 checks and served four distinct desktop streams. Both a duplicate stream for one user and a fifth user received HTTP 429. The completed OSS VM and its dedicated input cache were removed.

RC22 completed the native Framework upgrade to 17.0.34, FreePBX reload and SLL trust reconciliation. All 16 health checks passed. The separate native backup and restore trial also passed. During the full isolated build, 257 suites passed, one failed and 227 were unreached. The failed Composer check prompted RC23.

RC22 corrected Framework update reconciliation on verified vendor layouts. The previous helper reported six differences on a preserved FreePBX 17.0.34 installation. The corrected signed helper verified all 8,239 Framework files in that layout. Independent read-only inspection on the target verified both the candidate and its rollback inputs in 67.86 seconds. The target was running 0.2.0-beta at inspection. [Qualification results by package digest](installer-0.2.1-qualification.json)

RC21 corrected a storage admission failure on persistent bind mounts. The physical mount comparison passed in both installer paths, and 156 focused tests passed. The private package matched all 2,618 frozen source files. Read-only inspection on the target verified the reviewed Framework and rollback inputs in 55.61 seconds. The installed target version at inspection was 0.2.0-beta. [Qualification results by package digest](installer-0.2.1-qualification.json)

RC21 committed in 328.16 seconds on the six-listener Sangoma reconstruction using administrative port 50121. All ten prior rollback journals survived. On open-source FreePBX with ports 80 and 443, installation committed in 332.20 seconds. Both systems passed all 16 health checks and had five unique maintenance jobs. Default removal on the open-source guest preserved three closed phone batches and four recording rows.

The stock Sangoma ISO also installed RC21 and passed all 16 health checks.

On the open-source guest, a power cut during an upgrade was followed by offline recovery of 0.2.0-beta and a successful retry in 285.41 seconds. A separate upgrade preserved both legs of a local Asterisk call through a native FreePBX reload. The observer recorded 432 samples and normal clearing with cause 16. On a separately built manual FreePBX system the same package committed in 282.35 seconds and passed 16 health checks. A native backup and restore on the Sangoma reconstruction preserved history and schedules. Its archived key decrypted the restored configuration.

RC20 corrected a failure seen on the open-source FreePBX guest when Debian was already installing packages. Two independently issued publisher signatures verified the same installer and package. All 2,618 packaged files matched the frozen sources. The bootstrap accepted the signed installer and rejected a changed copy. Read-only inspection on the target PBX verified its existing Framework and rollback inputs in 62.24 seconds. The installed release at inspection was 0.2.0-beta. [Qualification results by package digest](installer-0.2.1-qualification.json)

On a copy of the exact disk from the Debian lock failure, RC20 waited for the frontend lock and finished installation in 347.23 seconds. The transaction committed, all 16 health checks passed and the old rollback record survived. Default uninstall exited zero and retained three closed phone batches and four recordings.

On the six-listener Sangoma reconstruction, RC20 committed in 378.93 seconds on administrative port 50121. All 16 health checks passed. The ten earlier rollback journals and five managed cron jobs survived. A native backup, restore and queued Repair passed in 218.98 seconds. The restored configuration decrypted with the key from that backup.

On open-source FreePBX, a power cut during an upgrade was followed by offline recovery of 0.2.0-beta. The retry installed 0.2.1-beta in 320.74 seconds. Both versions passed all 16 health checks, with three closed phone batches, four recording rows and independent cron entries preserved. A separate Lite installation on two cores and 2 GiB of RAM without AVX committed in 236.21 seconds. Four different clients established authenticated streams. A second stream for the same username and a fifth simultaneous stream each returned HTTP 429.

A separate RC20 upgrade preserved both legs of a synthetic call through the native FreePBX reload. The call observer recorded 427 samples, stable call identifiers and normal clearing with cause 16.

RC19 installed on the reconstructed administrative port 50121, returned exit code zero and reported 16 healthy checks. A separate root-started native backup and restore preserved group access to status, closed phone history and the maintenance schedules. The archived configuration decrypted with its own key. Queued Repair completed.

The owner approved a private installation on the local PBX after the lab checks pass. The other customer sites are unverified. Public distribution is on hold.

The previous RC18 installer committed on the six-listener reconstruction in 389.77 seconds and passed all 16 health checks. The open-source installation recovered previously stranded signature state and passed the same checks. RC18 failed the official build on a command-output regression.

RC17 installed in 372.34 seconds on the six-listener reconstruction using administrative port 50121. The transaction committed, all 16 installed health checks passed, and the five managed cron entries were present. The installer preserved all ten existing rollback journals and the four native recording records.

On RC14, the official stock ISO committed in 597.29 seconds and verified live desktop SSE. The HTTPS/PHP-FPM installation committed in 530.85 seconds and verified authenticated polling on port 5443. The manually installed FreePBX system completed a default uninstall and reinstalled in 236.45 seconds. The reconstructed six-listener Sangoma system committed in 318.63 seconds. All four installations passed 16 health checks and had five unique maintenance jobs. A subsequent queued Repair on the reconstruction preserved three closed phone batches and passed all 16 checks.

The RC12 package was tested separately. Its packaged and standalone recovery readers accept the same typed FreePBX diagnostics. The strengthened publisher-signing gate independently verified the unchanged RC12 package and installer. The focused regression run passed 215 checks across five suites. Full-build and whole-PBX results are recorded for each digest below.

The RC11 build stopped on the recovery-reader mismatch. Its signed installer and all 2,618 module files matched independent frozen inputs. The default Debian Apache sites served the RC11 API on HTTP 80 and HTTPS 443 on both loopback families. The candidate distinguishes native GUI timeouts, connection failures, unexpected pages, loader faults and oversized responses. The updated release gate checks the authenticated desktop transport helper.

RC12 installed on the reconstructed six-listener Sangoma PBX in 352.65 seconds. The administrative service used port 50121. All ten earlier 0.2.0-beta rollback records were present afterward. The transaction committed, all 16 Doctor checks passed, and the two root and three Asterisk maintenance jobs were unique.

The RC12 upgrade on the official OSS installation survived a guest power-off at final verification. Offline recovery restored signed 0.2.0-beta, three closed phone batches, four recording rows and the independent maintenance jobs. The retry committed in 311.23 seconds and passed all 16 Doctor checks. The signed read-only inspection on the production PBX separately verified its upgrade and rollback inputs.

RC10 was tested on the official stock ISO. Its 2,618 packaged files match the independently frozen sources. Native Apache served RC10 on stock HTTP port 80 and HTTPS port 443 over both loopback address families. On an independently provisioned official FreePBX ISO with System Admin, RC10 then installed from a clean baseline in 570.87 seconds. Its transaction committed, all 16 Doctor checks passed, all five maintenance jobs were unique and four authenticated requests succeeded on the live desktop stream.

RC08 installed successfully on the reconstructed Sangoma PBX and the separate stock OSS PBX. A later hard power-off test exposed an RC08 retry failure in desktop authentication accounting. The signed 0.2.0-beta installer had previously failed served PHP verification on the reconstructed guest. On the reconstructed site RC07 completed in 294.77 seconds and its signed successor RC08 in 337.34 seconds. Both exited 0 and recorded committed transactions. FreePBX reported 0.2.1-beta enabled and all 16 Doctor checks passed. Four distinct recordings remained and all five maintenance jobs were unique.

The RC06 retry exposed a separate PHP 8.2 deprecation during native module registration on the reconstructed guest. The installer exited 255 and its journal recorded a completed rollback. The menu exception introduced during development had inherited the module’s PHP attribute. RC07 places `AllowDynamicProperties` back on the module class. The strict module-construction regression exited 255 with RC06 and 0 with RC07.

The customer reported success through native module registration followed by served PHP verification failure and successful rollback. Their full effective Apache configuration was unavailable. The fixture combines the observed Debian 12, FreePBX 17, six-listener layout and Sangoma request-size protection with the published release-specific overlay. It uses synthetic addresses and distinguishes reconstructed directives from observed ones. [Reconstruction](../tools/fixtures/freepbx17-sangoma-custom-acp-route.json)

The machine-readable record contains the complete expected and observed behavior, preconditions, availability/security impact, correction, regression risks, source references, tests and limitations for each finding. It also records the individual acceptance cases, source-file digests and separate native guest evidence. [Qualification record](installer-0.2.1-qualification.json)

## Evidence and release gates

The JSON field `latest_privately_signed_package_sha256` identifies the assessed candidate. Look up that digest under `qualification_by_package_sha256` for the result, evidence filename and SHA-256 for each environment and acceptance case. For RC23, `native_boundary_cases` lists the outcome of each VM interruption, block-exhaustion and inode-exhaustion test. A pending row has no matching whole-PBX result for those exact release bytes. The table below also includes earlier candidates.

| Evidence | Result at this cutoff |
| --- | --- |
| Published 0.2.0-beta | Verified package SHA-256 `0def77274d45beae009e09aeea45271baa50bd64637019b6a5fa2da34114b693` and installer SHA-256 `a8a5b30df5859a08c4ac3e36f7896abf9a585f929acba6c9e77926a889811d23`. |
| Private rc01 | Verified archive SHA-256 `31fa0c5b33f8c417e983ae9f2e08ded9935bf206662c1855d2537aac22aca44c` and installer SHA-256 `d22e78f22866fb75d56e28ef579691496b210adcf76b8164526e90464786a562`. Later source changes require a fresh verification. |
| Private rc04 | Verified archive SHA-256 `1c46da2b193004892fedc137fb46c1491c12eb11b1cf3f7879575abba5dc8101` and installer SHA-256 `a471a484f43193f031a0023321221e11b1497441700abd35146147980ca590a1`. Includes the vendor FPM/MPM compatibility correction. |
| Private rc06 | RC06 package SHA-256 `021cc1b3ee017ce49a4337e73b45fe2357fb0b38917d142cbda3f1e338028e99` and installer SHA-256 `c91f3bc820b3bf1082e507c705eb81c14e2c9404d6a50051f221730eab554974`. Its release bootstrap verifier accepted the authentic installer and rejected a changed copy. |
| Private rc07 | Package SHA-256 `a968f66469c9b2017791a653a4a39b840f24925eede530dd6324b95530e82a24`, installer SHA-256 `7c6e9d2ec8648b50d09147b8d7bdc54d554e021e3616e6fdc260a946fbcc6307`. All 2,617 signed files matched their frozen build inputs. |
| Private rc08 | Package SHA-256 `9633b099de78cd577d45565eb4f8240909f6843b0977b5bf501576eddb9bfc0b`, installer SHA-256 `56cc47075495c137d32bb03012403eae0826d640a8fbb53d9b820044c6dcd551`. All 2,617 signed files matched the independent frozen build. |
| Private rc09 | Package SHA-256 `a05131587dfe68dd47d85613f3f596caea4c3ae9937b67d197352eee83c39d15`, installer SHA-256 `9cb5d9019d2d70598d9a6f567347787dd2facd9f04df95b5ac561ab07150cd72`. All 2,617 signed files matched the independent frozen build. |
| Private rc10 | Package SHA-256 `8281209436d9e03193bc0c73852f9878c78be1aad3f318cfaa18c8382440d35b`, installer SHA-256 `6446a49fa36f7be8438db20e26eab96176fc6c78cd2c02a7b33f947ac526da8f`. All 2,618 signed files matched the independent frozen build. |
| Private rc12 | Package SHA-256 `2d0ce382731575ba4633a30d8c9057be005d5f56f0124cb9e9b9929c32f63955`, installer SHA-256 `fffc5f89710a73594f4156fd09976ee7710b178db8c6b036ff2256e2147c45f6`. All 2,618 signed files matched the independent frozen build. |
| Private rc13 | Package SHA-256 `9ff82c132893d7055ead11334b24ecff3afa3ac04983c6c715d61941d60b4172`, installer SHA-256 `d7c966c33c1f9eeb0bd4c8a785391a16277f62c9296cec4e55441edf450b6e20`. All 2,618 signed files matched the independent frozen build. |
| Private rc14 | Package SHA-256 `741a5923a9170642e4c5e0cfd897d2787bc3fb48ada45e10d7e585e9b82127d0`, installer SHA-256 `a82cec160a42a2c62669b2d071b6fbf7d5fb77b2ca281f8f551c9a420b055a0e`. All 2,618 signed files matched the independent frozen build. |
| Private rc15 | Package SHA-256 `794713b47a307c75ed20723722e410c4d1ff237396c01281a7c58381dfc287d4`, installer SHA-256 `3f16099c5f161e2ce605f96c05d505daa913b20eca68e83d28145b0f7d0b9abe`. All 2,618 signed files matched the independent frozen build. |
| Private rc16 | Package SHA-256 `9d0d9f84b54d370594416cfae079287b69fe72aec41271248607ffe3e074fc40`, installer SHA-256 `a16a8212fef63bfbbb2cabc0512bc94c79f389962b15be6d52008592bfdc4da0`. All 2,618 signed files matched the independent frozen build. |
| Private rc17 | Package SHA-256 `e601be1b6a2be42673ec0759ecd0dcdbf24f4609bacef70ff8d0539eddbe116a`, installer SHA-256 `4cdd0b85dd43e158387ca2a96fe28060fafe6330a62ac8614b8df6df6f352310`. All 2,618 signed files matched the independent frozen build. |
| Private rc18 | Package SHA-256 `356bb4d1564fc350835d636bf353a45890ac9d27ca7e0b9468a75631dca85ef7`, installer SHA-256 `1625bfd597c10d88cad328d35e6787e1d5fe3e96778831c817fa5a0fa5d3d16f`. All 2,618 signed files matched the independent frozen build. |
| Private rc19 | Package SHA-256 `6ad0af09dd9ec051beb0041a1e377635b63e8396bd7b577b397b6a7aa2a62c61`, installer SHA-256 `2bbb9f70087ff860f55ac04ffed515b1cc81c0a61b75c24c4b6c16107694de21`. All 2,618 signed files matched the independent frozen build. |
| Private rc20 | Package SHA-256 `71117467edfe9bcc5524d0d4472edacfbf686e5a822dffa4d37e7b646c51c446`, installer SHA-256 `70a75076f123d523db9afc4ec7419641c2e5d9af81fe00a80a1d33f09812f6ba`. All 2,618 signed files matched the independent frozen build. |
| Private rc21 | Package SHA-256 `13f711df3b60bd6f79739ca217079fe83159ff97ac824803582b0540ed7c990e`, installer SHA-256 `1c549a1341e1001c8fa34a25fc49df71107ea90ce54719342de80a620479046d`. All 2,618 signed files matched the independent frozen build. |
| Private rc22 | Package SHA-256 `310523fd7abf4043551023e3e2fbdd9e3e0524d6cba8a90d036b9997592364a1`, installer SHA-256 `8c39cac3f73eac5048c06707b45355cb2cacab99a79cf1c0df00c0a2b846e263`. All 2,618 signed files matched the independent frozen build. |
| Private rc23 | Package SHA-256 `5a636db0efdc131ffce9d82a4044691e856de60ae22cf085c1c2aae84d061dc6`, installer SHA-256 `44f3f200de65e807eefbdf38b2a4ddae209cc0b3b702e5a309b8e149d7779aed`. All 2,618 signed files matched the independent frozen build. |
| Private rc24 | Package SHA-256 `168b981e8b4faf2076343c8c5f149abce12d9a9e1cfa1a09faec9cf3d492026e`, installer SHA-256 `91b6d8a77867a8e01a653fa1c88f58c451035246f15baa9b7cd18548042dba75`. All 2,618 signed files matched the independent frozen build. |
| Private rc25 | Package SHA-256 `1690cceb91d344065980930cd1cf37e1cd5599d7dec8afc7dcde958220a2f4d8`, installer SHA-256 `5e37a982c89e9237603d864589339ad3f1b929184d8856d48efe467f0a3bdc08`. All 2,618 signed files matched the independent frozen build. |
| Private rc26 | Package SHA-256 `845ab33c2b1147289d66c6c5242389961479c0b7d460192c3ee3bd98fd5017dc`, installer SHA-256 `ddeb8ec51466bef2b11d67cd852b79d82a2ef16a366d070feadfc4467bb19435`. All 2,618 signed files matched the independent frozen build. |
| Repeated installation on the reconstructed PBX | All ten installations of published 0.2.0-beta failed at served PHP and rolled back. The first attempt retained four distinct system recordings. Attempts 2–10 preserved the settings and four recordings. No SLL cron entries remained after any rollback. |
| Exact customer package versions | On Apache 2.4.68 and Asterisk 22.11.0, with an XFS installer journal, the signed baseline again failed served PHP. RC04 returned the expected version on both qualified 50121 routes, then rolled back at `framework_menu_failed`. |
| Routing and PHP | The reconstructed baseline selected restricted REST port 83. The candidate selected administrative port 50121. Actual mod_php and FPM tests used Debian PHP 8.2.36 and Apache 2.4.71. The customer reported Apache 2.4.68. |
| Lifecycle fixtures | Seventeen distinct isolated suites in the lifecycle evidence index passed. They include 432 Python tests plus the Asterisk shell suite. Several check simulated services or databases. |
| Signed RC07 on the reconstructed customer site | Apache 2.4.68, Asterisk 22.11.0, PHP 8.2.36, administrative port 50121. Installer exit 0, journal committed, Doctor 16/16. |
| Native Repair on RC07 | Service-account queue request and normal cron consumer completed in 108.2 seconds. Doctor 16/16. The three synthetic closed batches retained their original digest. |
| Signed RC08 on stock OSS | Fresh retry using a local Debian dependency cache. Installer exit 0, new journal committed, Doctor 16/16 in the port 80 guest without System Admin. |
| Stock upgrade from signed 0.2.0-beta to RC08 | Installer exit 0, new journal committed, Doctor 16/16. Three closed phone batches, four recordings and five SLL schedules preserved. Two unrelated asterisk-account cron snapshots differed. The original and final digests were independently reproduced from the same seven FreePBX jobs with their native generated schedules and order. |
| Default retained-data uninstall of RC08 | Exit 0 after the actual stock upgrade on the independently provisioned official OSS guest. A separate native observer confirmed runtime removal, healthy FreePBX, absence of SLL routes/jobs, and preserved configuration, keys, tones, recordings and history. |
| Signed RC08 on the reconstructed customer site | Custom administrative port 50121, five restricted service listeners, Apache 2.4.68, Asterisk 22.11.0 and PHP 8.2.36. Install 337.34 seconds, exit 0, new journal committed, Doctor 16/16. |
| First full RC08 fixture run | 367 suites passed before the weather queue deadline test failed. Linux briefly reported a grandchild running with SIGKILL pending. The test now waits for its pidfd to report terminal exit, with a 500 ms limit. The unchanged signed worker passed all 48 weather tests and 11 repeat/negative controls. |
| Native RC08 desktop deletion | The desktop remained authorized until Apply Config. The removed account then returned HTTP 401, its peer still returned 200, and a replacement account could reuse the slot and authenticate. Chromium confirmation and cancellation were tested separately. |
| Official isolated release build | The official unsigned RC08 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| RC09 complete release build | The official run passed 178 suites, then stopped on a 200 ms test race in announcement startup. The other 306 suites did not run. The corrected worker suite passed all 26 tests and separately verified timeouts before and after claim. |
| Official FreePBX ISO, signed RC09 | Stock HTTP/HTTPS ports 80 and 443, Apache 2.4.71, PHP 8.2.36 and Asterisk 22.12.0. Installation stopped on the final desktop authentication check after 578.27 seconds. The native runtime and four authenticated stream requests returned HTTP 200. In a separate signed replay the installer rejected the genuine first frame because its retry and id fields preceded the event. The journal recorded a completed rollback. |
| RC10 focused verification | All 161 checks across five suites passed, with zero skips. They exercised served mod_php and FPM capabilities, the installed Doctor, six-port Sangoma route qualification, separate single-family TLS 50443 listeners, and desktop probe response classification. |
| Official FreePBX ISO, signed RC10 | Passed from the same clean checkpoint used in the RC09 comparison. Journal committed in 570.87 seconds. Doctor passed 16/16. The native Apache log recorded four successful desktop stream requests and zero polling requests. |
| Official isolated release build | The official unsigned RC12 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| Manual FreePBX 17 source installation | On independently built Asterisk 22.12.0 and Framework 17.0.33.4, the RC12 installer committed in 321.56 seconds. Doctor passed 16/16 and all five jobs were present. The native FreePBX service had been restored to the vendor-supplied executable mode and cold-booted before this test. |
| RC12 HTTPS/PHP-FPM on the vendor ISO | The installer committed in 511.09 seconds and passed 16/16 Doctor checks. A certificate-verified request to port 5443 ran PHP-FPM 8.2.36. Apache recorded the advertised stream refusal and a successful authenticated poll. |
| RC12 Lite and retained-data uninstall on official OSS | With two vCPUs, nominal 2 GiB RAM and no AVX, four distinct desktop sessions authenticated. A duplicate session for one username and a fifth client received HTTP 429. A separate signed Standard default uninstall retained three closed batches and the original recordings while removing module files, HTTP routes and scheduled jobs. |
| Official isolated release build | The official unsigned RC14 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| Official isolated release build | The official unsigned RC15 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| Official isolated release build | The official unsigned RC17 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| Official isolated release build | The official unsigned RC19 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| RC19 paging audio fixture | One repeat build lost the synthetic caller’s first 150 ms of speech. Asterisk’s silence detector counts a missing frame interval as silence. The original recording was unavailable. The fixture now reads the caller’s PCM, checks the recorded 880 Hz tone against the native stop time and measures leading audio at the recipient. The focused run recorded 1.42 seconds of tone and seven leading packets on the same signed runtime. [Asterisk source](https://github.com/asterisk/asterisk/blob/22.12.0/apps/app_waitforsilence.c#L183-L215) |
| Official isolated release build | The official unsigned RC20 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| Official isolated release build | The official unsigned RC21 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| Official isolated release build | The official unsigned RC23 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| Official isolated release build | The official unsigned RC24 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| Official isolated release build | The official unsigned RC26 build completed 485/485 registered suites. Its package SHA-256 matched the private publisher-signed archive byte for byte. 2 suites reported conditional skips, detailed in the qualification JSON. |
| Final guest qualification | The per-digest matrix records component, artifact and whole-PBX results separately. Individual guest observations and artifact identities are recorded in `native_runs`. The three original customer PBXs remain unavailable for final-candidate installation testing. |

On the reconstructed PBX, the registered menu contained all 13 expected items. The original PHP command returned status 151 after successfully verifying them. The same call under the same service identity returned zero with explicit success after verification. The result repeated on the installed candidate after an actual guest power cut and reboot. The new verifier distinguishes bootstrap, module lookup and navigation errors and requires positive confirmation that validation finished.

The official OSS installer exited 123 during removal of the commercial `oracle_connector` module. Its second run with the same signed package sources and `--opensourceonly` completed. The resulting guest served FreePBX on port 80 with Framework 17.0.33.4 and without System Admin. Offline SLL installation also needs a local source for Debian dependencies. The standard SLL package carries its application assets separately. After staging the Debian prerequisites independently, signed RC08 committed on this guest in 252.3 seconds and all 16 Doctor checks passed.

## Findings

References marked “Released” refer to `v0.2.0-beta`, Git `7a3e57c91ef8fc1be409311f64d58aa7c4dff56f`. Candidate links address the source tree captured by the qualification record.

### SLL-INST-001 · Sangoma oversized-form denial

**Confirmed on supplied reconstruction.** The reported 50121 administrative virtual host uses two AND-linked header conditions and a terminating denial for oversized form submissions. The old sanitizer discarded the condition identities. On the reconstruction, the released classifier selected port 83 and the native REST service actually returned 403.

The candidate recognizes only the exact bounded sequence, which a bodyless SLL GET cannot satisfy. Native mod_php served the probe on 50121. Changed ordering, an OR link, altered flags and unconditional denial still fail qualification. Customer-specific causation requires the missing full effective capture. [Apache rewrite conditions](https://httpd.apache.org/docs/2.4/mod/mod_rewrite.html)
The redirect grammar now admits a positive anchored literal hostname and optional port only when the rule proves the requested path is unaffected. Tests covered the API and a separate enabled operator portal, altered host expressions, OR conditions and internal index dispatch.

Released `tools/install_release.sh:2143`, `slsmassnotifyserver/LocalWebProbe.php:251`. Candidate [install_release.sh line 2332](../tools/install_release.sh#L2332), [LocalWebProbe.php line 340](../slsmassnotifyserver/LocalWebProbe.php#L340).

### SLL-INST-002 · Selecting the served runtime response

**Confirmed and corrected in source and component tests.** A status-only match could select unrelated HTML or hide a definitive failure from an SLL instance on another qualified listener.

The selector checks the SLL schema and reconciles independently qualified listeners under one deadline. Two real loopback listeners covered invalid-first/valid-second and healthy/failing-SLL mixtures. A true SLL failure, stale version or unexamined candidate prevents a clean result.

Released `tools/install_release.sh:2296`, `tools/install_release.sh:10657`. Candidate [LocalWebProbe.php line 815](../slsmassnotifyserver/LocalWebProbe.php#L815), [LocalWebProbe.php line 732](../slsmassnotifyserver/LocalWebProbe.php#L732).

### SLL-INST-003 · Persistent probe diagnostics

**Confirmed; authority and HTTP diagnostics implemented.** The old served probe discarded execution diagnostics and reduced materially different failures to one message. This made a late rollback difficult to diagnose.

The root receiver validates a bounded worker frame and records a fixed category, counts, candidate ports, status, elapsed time and approved capability names. A secret-bearing synthetic frame failed validation and the protected log excluded its contents.

Released `tools/install_release.sh:2143`, `slsmassnotifyserver/LocalWebProbe.php:37`. Candidate [install_release.sh line 11181](../tools/install_release.sh#L11181), [LocalWebProbe.php line 815](../slsmassnotifyserver/LocalWebProbe.php#L815).

### SLL-INST-004 · Route checks before and after activation

**Confirmed; projected and live gates implemented.** An unqualified Apache topology could remain undiscovered until after native registration and runtime activation.

The candidate checks a projected publisher overlay before disruptive operations and checks the actual route again after activation. The reconstruction exercised both native Apache configuration capture and the served endpoint. Full guest timing belongs to the signed lifecycle run.

Released `tools/install_release.sh:11940`, `tools/install_release.sh:12017`. Candidate [install_release.sh line 2472](../tools/install_release.sh#L2472), [install_release.sh line 12619](../tools/install_release.sh#L12619).

### SLL-INST-005 · Custom HTTP and HTTPS ports

**Existing dynamic authority confirmed, separate guessed fallback fixed.** The release already discovered ports for installation. Another readiness path guessed usual web ports and could contact an unrelated local service or report a false failure.

Dynamic discovery qualified 80/IPv4, 443/IPv6, 50121 and a high TLS port in the authority fixtures. Native Apache mod_ssl and PHP then served the signed candidate at port 50443 over IPv4-only and IPv6-only bindings. The selector admitted exactly one administrative address in each case and the restricted service still returned 403. The original Debian Apache package site files were also exercised on HTTP port 80 and HTTPS port 443. Both sites served RC07, RC08 and RC09 in independent runs, and both loopback families qualified for each site.

Released `slsmassnotifyserver/LocalWebProbe.php:125`, `slsmassnotifyserver/bin/sls_mass_notify/sls_web_readiness.py:35`. Candidate [sls_web_readiness.py line 19](../slsmassnotifyserver/bin/sls_mass_notify/sls_web_readiness.py#L19), [LocalWebProbe.php line 457](../slsmassnotifyserver/LocalWebProbe.php#L457).

### SLL-INST-006 · Inherited and inferred virtual-host identity

**Prior support confirmed; missing combination now exercised.** The release had support for unnamed virtual hosts, but the reported mix of inferred IP, different saved hostname, multiple services and port 50121 lacked coverage.

The synthetic public identity 192.0.2.24 qualified only for the provable administrative binding. Overlap, hostname mismatch and precedence ambiguity remained errors.

Released `slsmassnotifyserver/LocalWebProbe.php:307`. Candidate [LocalWebProbe.php line 403](../slsmassnotifyserver/LocalWebProbe.php#L403), [LocalWebProbe.php line 457](../slsmassnotifyserver/LocalWebProbe.php#L457).

On the installed RC23 six-service reconstruction, Apache inferred a single IPv4 identity without a global or virtual-host ServerName. Both the actual saved SLL hostname and a second synthetic hostname differed from that identity. The signed helper selected only administrative port 50121 over both loopback families for the control, desktop, stream and media paths. The native guest used its virtual network address. The separate fixture uses the reserved public-example IPv4 address.

### SLL-INST-007 · Restricted Sangoma service virtual hosts

**Confirmed on supplied reconstruction.** A service-specific virtual host can inherit the same DocumentRoot as FreePBX while explicitly denying administrative paths. On the reconstruction, the baseline selected exactly such a service.

The candidate checks scoped authorization and dispatch. Its reconstructed selection excluded ports 81, 82, 83, 84 and 6002; only the 50121 administrative route qualified.

Released `slsmassnotifyserver/LocalWebProbe.php:140`, `slsmassnotifyserver/LocalWebProbe.php:361`. Candidate [LocalWebProbe.php line 457](../slsmassnotifyserver/LocalWebProbe.php#L457), [LocalWebProbe.php line 180](../slsmassnotifyserver/LocalWebProbe.php#L180).

### SLL-INST-008 · Consistent authority for local requests

**Inconsistent repair caller and capture drift confirmed; residual concurrency limitation.** Separate probe and repair callers could have different authority assumptions, and Apache could change between configuration capture and credential use.

The reviewed callers use qualified loopback-bound targets and a checked configuration generation. Native tests rejected a changed generation. An independent Apache reload or administrator edit can still race an individual HTTP exchange; arbitrary custom routing remains outside the qualified set.
A hostname redirect safe for the API can still capture the operator portal. Qualification now evaluates the actual portal paths. Tests exercised a different saved hostname and a protected internal index.

Released `slsmassnotifyserver/Slsmassnotifyserver.class.php:17274`, `slsmassnotifyserver/LocalWebProbe.php:540`. Candidate [LocalWebProbe.php line 843](../slsmassnotifyserver/LocalWebProbe.php#L843), [LocalWebProbe.php line 857](../slsmassnotifyserver/LocalWebProbe.php#L857).

The follow-up audit reproduced three cases where a healthy listener masked a fault on another listener. Doctor now retains an identified SLL response with invalid fields. Generated-media verification retains a marked policy configuration failure. The native FreePBX GUI checker preserves a recognized ionCube loader error at HTTP 200, 500 or 503. Both listener orders passed the isolated regression tests. Unrelated HTML followed by a healthy FreePBX login still passes. The diagnostics expose fixed categories, status and conflict information. [Doctor response checks](../slsmassnotifyserver/bin/sls_mass_notify/sls_install_doctor.py#L185) · [Media checks](../slsmassnotifyserver/LocalWebProbe.php#L7) · [FreePBX GUI checks](../slsmassnotifyserver/bin/sls_mass_notify/sls_web_readiness.py#L130)

Doctor previously guessed the protocol on each native virtual host. It now qualifies each requested path using the same sanitizer and pinned classifier as the installer. Both installer gates qualify the actual FreePBX GUI path at `/admin/config.php`. The exact 1,657-byte admin override matches the Framework 17.0.33.2 signed-file record and the reviewed 17.0.33.4 source archive. Changing the file by one byte prevented that route from qualifying. In the reconstruction, both HTTP address families qualified only the administrative listener on port 50121. The installer and Doctor detect an inventory change across the anonymous GUI request. Unprivileged profiles report an unavailable inventory when Apache permissions prevent inspection. The permanent qualification JSON records the individual suites and input hashes. [Installer GUI check](../tools/install_release.sh#L9330) · [Sangoma and authority tests](../tools/test_installer_local_web_capture.py#L134) · [Doctor tests](../tools/test_installation_doctor.py)

### SLL-INST-009 · Publisher authentication and release continuity

**Mandatory release gate remains open.** A helper-only customer patch would disagree with the authenticated installer and archive. The released 0.2.0-beta baseline was independently checked.

Private candidates rc01, rc04, rc05 and rc06 passed publisher verification for their recorded digests. The RC06 and RC07 bootstrap verifiers accepted the signed installer and rejected a changed copy. Distribution approval requires the remaining digest-bound guest tests.

Released `tools/install_release.sh:2143`, `tools/sign_release.py:228`. Candidate [install_release.sh line 2432](../tools/install_release.sh#L2432), [check_release_identity.py line 129](../tools/check_release_identity.py#L129).

### SLL-INST-010 · Asterisk reload postconditions

**Confirmed silent operational warning; live postconditions already existed.** The manager, SIP NOTIFY and dialplan reloads could return nonzero without a warning. Their corresponding runtime-state tests already existed.

The candidate records each warning. It still requires active provider/manager action, authenticated AMI, collector readiness and paging routes. The shell tests exercise handled CLI failures; live handset display/audio is a distinct test.
The two remaining tolerated module-load CLI results are followed by mandatory postconditions for the module and its registered capability. The Asterisk capability suite reproduced a successful CLI exit with an unavailable module and rejected it. [Module postcondition](../tools/install_release.sh#L4696) · [Capability check](../tools/install_release.sh#L4723)

The maintenance Apache syntax check also has an explicit checked status. Private command fixtures exercised both checks: a fatal status prevented completion, while a warning about an unrelated DocumentRoot with status zero continued.

Released `tools/install_release.sh:12005`, `tools/install_release.sh:10539`. Candidate [install_release.sh line 12705](../tools/install_release.sh#L12705), [install_release.sh line 11058](../tools/install_release.sh#L11058).

### SLL-INST-011 · Actionable verification failures

RC18 refused an initial snapshot before native backup overlap. The guest log identified an active enterprise process, but the operator saw only configuration coordination. The correction distinguishes a still-busy enterprise worker from an unreadable or active notification baseline, and only publishes a complete baseline. [install_release.sh line 2794](../tools/install_release.sh#L2794) [sls_install_transaction.py line 914](../slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py#L914)

On the split-filesystem ISO test, staged admission found 1,169,768,448 bytes available on `/var` and required 1,649,706,804 bytes. The signed RC12 stopped before activation and recorded an abandoned transaction, but the support message told the operator to close settings editors. The working source records `hardware admission` and `resource_admission_failed` for this case. It prints the specific filesystem requirement and keeps the detailed inventory in the protected log. Four isolated suites passed 211 checks after reproducing the error.

The RC11 full build exposed a retry failure when a protected transaction contained one of the five new FreePBX GUI error categories. RC12 accepts those categories during recovery and checks the packaged reader against its standalone copy before signing. The signing regression also covers a duplicate embedded reader.

**Confirmed broad stage and loss of operation identity.** A failed worker, native integration or history check could surface as the broad post-install stage. An administrator reviewing a rolled-back system needed the specific operation.

The installer sets a category and remediation in its current shell before checking the operation. The transaction fixture preserved module_integration_failed and exit 34 after rollback and cleanup. Early failures use the protected log as soon as logging is available.
Both maintenance Apache syntax checks preserved the native fatal diagnostic in the private test log. All 19 maintenance failure-propagation cases passed.

The official ISO with an additional HTTPS/FPM listener also exposed misleading network-download guidance after the package had already passed authentication. The corrected preflight reports failed PHP security or FreePBX page checks under platform validation. A regression exercised all three failures through the installer entry point and verified each message in the protected log.

Released `tools/install_release.sh:12013`, `tools/install_release.sh:11161`. Candidate [install_release.sh line 2175](../tools/install_release.sh#L2175), [install_release.sh line 2180](../tools/install_release.sh#L2180).

On the reconstructed Sangoma PBX, a queued RC12 Repair failed during the strict AMI check and succeeded on a later attempt on the same guest. The original exception does not identify the failed AMI exchange. An independent six-second response reproduced a separate mismatch between Repair and installer deadlines. The corrected Repair records the failed operation and a reviewed diagnostic code. The RC13 native Repair finished in 182.5 seconds, preserved three seeded phone batches, and passed all 16 health checks. The only packaged change from RC13 to RC14 was synchronizing the operator guide. [Strict AMI check](../slsmassnotifyserver/PhoneEventService.php#L175) · [Maintenance operation](../slsmassnotifyserver/bin/sls_mass_notify_maintenance.sh#L1313)

### SLL-INST-012 · Observing final state without repairing it

**Confirmed state changes inside final verification.** Final verification could sign modules, enroll backup jobs, repair metadata, repair AMI or record worker health.

Mutation occurs during the owned integration stage. Final checks read native signature status, backup-job coverage, file metadata, live AMI/provider state and worker health. Isolated rollback and completion tests checked the split. Vendor modules and service audit logs may still perform their normal request accounting.

Released `tools/install_release.sh:11161`, `tools/install_release.sh:11196`. Candidate [install_release.sh line 11813](../tools/install_release.sh#L11813), [install_release.sh line 11677](../tools/install_release.sh#L11677).

### SLL-INST-013 · Authenticated release identity

RC16 exposed a missing build check. Its PHP configuration reader and installer were each signed, but the installer contained the previous reader digest. A reconstructed fresh retry with retained settings stopped before creating an installation transaction. The original RC16 full build passed 456 registered suites before the existing end-to-end web preflight test caught the same failure. The remaining 28 suites did not run. The release gate now compares the staged and installed PHP copies and the current Python reader against the installer pins. It also checks the immutable 0.2.0-beta reader used for recovery. A reader mismatch at runtime records `apache_config_reader_unverified` before any saved hostname is used.

**Confirmed and corrected.** A literal 0.2.0-beta in the old served verifier could reject a correct future release. Separate source versions could also let the package and runtime disagree.

The candidate obtains its expected version from authenticated metadata and compares it with the version actually served. The release builder/signer checks the archive against XML, API, updater, UI and other release identity. A stale compiled endpoint and duplicate identity members were rejected.

Released `tools/install_release.sh:10674`. Candidate [install_release.sh line 11181](../tools/install_release.sh#L11181), [check_release_identity.py line 129](../tools/check_release_identity.py#L129).

### SLL-INST-014 · Runtime JSON schema validation

**Confirmed and corrected.** JSON arrays, strings or null could reach a mapping operation in the old verifier. A malformed success could also omit capability information.

The runtime identity, expected types, missing list, status, SAPI and version must agree. Tests exercised invalid JSON, incorrect field types, wrong identities and contradictory responses. A recognized malformed SLL result blocks certification.

Released `tools/install_release.sh:10667`. Candidate [LocalWebProbe.php line 754](../slsmassnotifyserver/LocalWebProbe.php#L754), [LocalWebProbe.php line 815](../slsmassnotifyserver/LocalWebProbe.php#L815).

### SLL-INST-015 · Terminal journal and installer exit status

**Confirmed durable completion disagreement, reproduced in fixtures.** The old installer could mark the transaction committed before checking final settings and could reverse a committed journal when optional cleanup failed.

The exit guard now owns commit publication. Drift retains the live and snapshot configurations. A post-rename sync error triggers readback and a further sync. Indeterminate durability preserves evidence. Native fixtures covered terminal-state protection, failure and retained evidence.

Released `tools/install_release.sh:12025`, `tools/install_release.sh:3038`. Candidate [install_release.sh line 3395](../tools/install_release.sh#L3395), [install_release.sh line 3463](../tools/install_release.sh#L3463).

### SLL-INST-016 · Native prerequisites outside the SLL transaction

**Confirmed intentionally retained native prerequisites; operator boundary clarified.** The authenticated native Dashboard can be installed before SLL starts its main journal. Debian packages, repository metadata and verified speech assets can persist after rollback.

The operating instructions describe each ownership boundary. Native package changes and referenced recordings require separate handling. SLL records its own static, registration, settings and maintenance recovery. A verified rollback describes that recorded scope.

Released `tools/install_release.sh:11934`, `tools/install_release.sh:11940`. Candidate [install_release.sh line 12622](../tools/install_release.sh#L12622), [install_release.sh line 12629](../tools/install_release.sh#L12629).

### SLL-INST-017 · External command deadlines

The RC18 build passed 478 of 485 registered suites before one deadline suite failed and six remained unreached. The failing case had a complete native TERM response with a truncated diagnostic at a temporarily full output pipe. In a controlled 32,768-byte case both entry points previously forwarded only 4,096 bytes. The corrected supervisor uses the remaining fixed grace to drain pending output. The isolated deadline suite passed all 44 tests. [install_release.sh line 1459](../tools/install_release.sh#L1459) [uninstall_release.sh line 532](../tools/uninstall_release.sh#L532)

**Partially confirmed; cited fwconsole and Asterisk already supervised; other calls newly bounded.** The cited fwconsole and Asterisk commands already went through supervised deadlines. Other APT, service, Apache and timezone paths could wait without a fixed boundary.

The normal APT supervisor uses 20 minutes and the service manager uses 90 seconds. Apache/zone checks and Asterisk CLI use 20 seconds where documented. Real descendant fixtures exercised cancellation. Early no-Python bootstrap uses a process-group timeout; kernel I/O stalls remain a separate limit.

The first full RC15 build passed 478 of 485 registered suites before the native CLI fixture timed out on a healthy command. Its test harness imposed the simulated stall deadline of 200 ms on every command. A 350 ms healthy startup reproduced the failure for both install and uninstall. Limiting the shortened deadline to deliberately stalled commands restored all 43 tests in that suite, including the hung-child, exit-code, identity and argument checks. The packaged command supervisors retain their operational deadlines. [Native CLI tests](../tools/test_installer_asterisk_cli_deadline.py#L132)

Released `tools/install_release.sh:1557`, `tools/install_release.sh:1559`. Candidate [install_release.sh line 1109](../tools/install_release.sh#L1109), [install_release.sh line 1683](../tools/install_release.sh#L1683).

The first RC23 official build passed 478 suites before an account-transition test expected exit 124 and observed 137 inside the deadline. Six suites remained. A controlled repeat showed why the 100 ms test grace could produce that result. With observable TERM acknowledgements and 600 ms of test grace, all eight cooperative transitions returned 124, both resistant transitions returned 137 and all 44 deadline tests passed. [Account-transition test](../tools/test_installer_asterisk_cli_deadline.py#L515)

The first RC24 build passed 478 suites before the uninstall diagnostic-output test expected 124 and observed 137. The original log does not establish the scheduling of its reader. On both signed entries a controlled slow reader reproduced escalation with 400 ms of grace and received the full 1 MiB with the two-second Asterisk grace. With the real caller pipe held full for 550 ms, both accelerated tests failed and both two-second tests passed. All 44 deadline checks passed in the focused run. [Diagnostic-output test](../tools/test_installer_asterisk_cli_deadline.py#L553)

### SLL-INST-018 · Bash conditional failures and script enumeration

A same-size edit could leave both filesystem timestamps unchanged during a protected configuration read. Snapshot, digest and restore now observe changes to the open inode, recheck its name, and make two bounded digest passes if kernel events are unavailable. Tests covered coarse timestamps, unavailable watches, stable sources, changed bytes, output publication and explicit initial-inspection failures. [install_release.sh line 9977](../tools/install_release.sh#L9977)

**Confirmed conditional failure loss, independently reproduced for APT and all three staged inventory walks.** Conditional Bash invocation could swallow an APT exit 42. All three staged PHP, shell and Python find operations could also fail without the syntax qualification failing.

The package functions return the actual command status, and the three script walks check both pipe stages using NUL-delimited filenames. Injection against the published installer reproduced the failures. The same fixture passed on the candidate.

Released `tools/install_release.sh:8326`, `tools/install_release.sh:8373`. Candidate [install_release.sh line 8864](../tools/install_release.sh#L8864), [install_release.sh line 8911](../tools/install_release.sh#L8911).

### SLL-INST-019 · Independent native configuration edits

On RC20, a FreePBX backup correctly reported the worker busy while SLL coordinated configuration. The backup completed after maintenance. The first trial also picked up Debian’s unattended Apache update from 2.4.68 to 2.4.71. The original package comparison caught four changed Apache packages. Read-only inspection of both disks reproduced the package hashes, and rebooting the updated disk passed all 16 health checks. A controlled repeat preserved all 1,362 installed package versions, settings, recordings and schedules. Both Debian timers returned to their original active state. A separate earlier attempt stopped during cold-start diagnostics before launching either the installer or backup.

On RC19 the first concurrency trial stopped at its initial health check. Both transaction counts stayed at 11, and the original runner discarded the failing check name. The independent retry started with 16 healthy checks. FreePBX reported a busy scheduling worker during maintenance and produced a verified 12,940-byte SLL backup after maintenance. The installer committed, all recorded preservation checks passed and all 16 health checks passed again.

RC18 completed the original root-started FreePBX backup, restore and queued Repair. The archive decrypted with its single archived key, all 16 Doctor checks passed and closed history and schedules were preserved. A separate read-permission test found that a group-only status observer lost access after the vendor switched only the effective UID. The fix stages the status replacement with the service group while preserving the permanent status mutex. Only a fresh pre-mutation snapshot retries a transient enterprise worker, for up to ten seconds. [sls_atomic_json.php line 60](../slsmassnotifyserver/bin/sls_mass_notify/sls_atomic_json.php#L60) [sls_install_idle.py line 608](../slsmassnotifyserver/bin/sls_mass_notify/sls_install_idle.py#L608)

On the six-listener guest, a native backup correctly found the scheduling worker busy during maintenance. After maintenance a root-started retry exited zero, reported a key access error and wrote a 1,152-byte archive without SLL data. FreePBX Backup 17.0.13 switches the user to Asterisk at line 83 of its console command and retains the invoking groups. The same command on the same guest completed with the service account's normal primary group. A snapshot comparison localized the failure to the root-owned keyring. [FreePBX Backup console](https://github.com/FreePBX/backup/blob/release/17.0/Console/Backup.class.php#L69)

A trial on a branch of the preserved failed disk granted the already-authorized Asterisk user directory traversal and key read access. The original root-started vendor command produced one archive, with the installed module identity, byte-identical encrypted settings and one recovery key. It reported zero errors and warnings. The trial restored the original access metadata. The candidate installs the named user entry on POSIX ACL filesystems and preserves read-only service access across rotation. Group-only filesystems retain their existing permissions and receive the native invocation in the error message. Independent whole-PBX evidence for each signed digest appears in the qualification matrix.

The signed RC17 stock backup refused a snapshot while the scheduling worker was busy. After maintenance, the original root-started FreePBX command produced a 13,159-byte archive with byte-identical encrypted settings, module metadata and a recovery key. The concurrency test then flagged a changed Asterisk crontab hash. An independent read-only comparison of both disks showed that FreePBX regenerated the times of four stock jobs. Both root jobs, all three SLL service jobs and every independent administrator entry were preserved. The complete RC17 backup overlap retest committed, verified a second archive with the matching settings, preserved all independent state and passed all 16 installed health checks.

The RC17 stock backup also decrypted successfully with the single key included in its archive. The subsequent root-started single-module restore printed success, but its preparing marker never reached the live directory. The preserved staged file had the Asterisk UID and group 0. The configuration it had to replace used the same UID with the Asterisk group. Supplying the normal service group on a separate branch of the same disk committed the restore, rotated the control key and preserved schedules and closed history. FreePBX catches module exceptions in its single-module handler, so the test checks the live data and commit marker independently. [FreePBX single-module restore](https://github.com/FreePBX/backup/blob/release/17.0/Handlers/Restore/Single.php).

The service-group control exposed a separate repair failure after native ownership maintenance set the Asterisk runtime directory to mode 0775. Cron consumed the request, the worker exited 1 and progress remained queued. The candidate validates private group-inheriting staging before the first live restore write. It publishes maintenance progress as the Asterisk account when the fixed runtime directory belongs to that service. Isolated tests verified rollback after the first marker, unchanged protected evidence, the vendor directory mode and rejection of unsafe owners and links. The signed native retest is tracked separately. [Restore staging](../slsmassnotifyserver/Slsmassnotifyserver.class.php#L625) · [Runtime permissions](../slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py#L543) · [Maintenance progress](../slsmassnotifyserver/bin/sls_mass_notify_maintenance.sh#L429).

**Confirmed overwritten native configuration in prepare and rollback; other native concurrency scenarios remain open.** Recognizing a service, Apache or logrotate file by prefix allowed an independently edited native file to be overwritten during preparation or rollback.

Exact historical templates and a snapshot-bound rotation intent now limit writes. Recovery detected an administrator changing even to another valid retention period. Previous release recovery uses the original authenticated helper and settings. Native-file fixtures passed. Races with package updates, live Apply Config and unrelated writers need whole-host qualification. The reviewed Framework inventory can now bind every file inside its dedicated Composer directory. Both the upgrade comparison and restoration check retain this scope. The final trust, upgrade, recovery and rollback suites passed all 224 tests, including a directory mutation during enumeration. [sls_module_trust.py line 359](../slsmassnotifyserver/bin/sls_mass_notify/sls_module_trust.py#L359) · [sls_upgrade_trust.py line 1788](../slsmassnotifyserver/bin/sls_mass_notify/sls_upgrade_trust.py#L1788).

Released `slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py:1021`, `slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py:1054`. Candidate [sls_privileged_install.py line 1065](../slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py#L1065), [sls_privileged_install.py line 1104](../slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py#L1104).

RC19 rolled back a Standard installation when another apt-get held the dpkg frontend lock. Its incident recorded dependency installation, exit 100 and a generic command failure. RC20 lets APT wait for a dpkg lock and retries a metadata refresh only on a confirmed lock refusal. Isolated native APT tests covered temporary and persistent frontend, administration and list locks, plus an unrelated package error after the lock cleared. [Debian APT lock implementation](https://github.com/Debian/apt/blob/2.6.1/apt-pkg/deb/debsystem.cc)

RC23 Repair committed during a real local Debian package installation. An independent APT client observed the lock. On the first attempt APT rejected the test fixture's local archive option before the package install hook ran. On the second, both operations completed and a separate unattended Debian update changed exactly four Apache packages. Read-only comparison of the two preserved VM disks confirmed that update. A controlled repeat isolated the original package operation, preserved the complete package inventory and settings, restored the Debian timers, and passed all 16 signed health checks.

A signed native Framework update from 17.0.33.4 to 17.0.34 and the subsequent FreePBX reload both succeeded. RC21 then stopped reconciliation because it carried three omitted vendor packaging files forward as local customizations. Both authenticated Framework archives permit those files to be absent. On the same preserved disk the RC21 helper produced six review entries. RC22 compared 8,239 Framework files and produced none. All 11 focused trust tests passed, including divergent local bytes and same-version file loss. [Framework transition comparison](../slsmassnotifyserver/bin/sls_mass_notify/sls_upgrade_trust.py#L1829)

RC22 completed the native Framework 17.0.33.4 to 17.0.34 upgrade, FreePBX reload and SLL reconciliation with exit code zero. All 16 installed checks passed. A separate isolated release gate failed when a directory gained a package file during a complete Composer inventory. Directory timestamps alone can stay the same between observations. RC23 reads the entries again through the same directory descriptor and checks both membership and the timestamp. The two-view regression failed on RC22 and all 35 module trust tests passed after correction. [Complete Composer inventory](../slsmassnotifyserver/bin/sls_mass_notify/sls_module_trust.py#L343)

### SLL-INST-020 · Hard interruption and repeatable recovery

RC23 completed a fresh-install rollback after a power cut at cron installation while systemd retained a failed result for the removed collector unit. RC24 resets only this service when its recorded pre-install state was inactive and the enable state matches. It rereads systemd before declaring recovery complete. A repeated power cut restored the inactive state and the signed retry passed 16 checks. The three isolated suites passed 161 tests. Four timing-fixture checks use an executable test shim under `/run`, which this PBX mounts with `noexec`. Those checks passed in the project’s isolated runner. A separate read-only check on this PBX verified that the signed helper resolves its real PHP 8.2.36 and the required semaphore and POSIX functions under the unprivileged PBX account. [Collector recovery](../slsmassnotifyserver/bin/sls_mass_notify/sls_installer_recovery.py#L928)

On the RC23 Sangoma reconstruction, cutting VM power after the signed writer synced the new commit file and before XFS published its rename left the original transaction unfinished. A plain install returned exit 3. Authenticated offline recovery restored the previous native state. A fresh install then committed and passed all 16 health checks. The guest boot IDs differed across the cut.

With RC17 on the open-source-only guest, a hard power cut during final verification forced a new guest boot. Offline recovery restored the published 0.2.0-beta installation and preserved the three seeded closed phone batches and the independent administrator schedules. The subsequent signed retry committed in 292.88 seconds and passed all 16 installed health checks.

On the official open-source-only guest, a power cut during final verification of RC15 forced a new guest boot. Recovery restored published 0.2.0-beta, all three seeded closed batches and the independent cron entries. A fresh retry committed RC15 in 344.85 seconds and the original interrupted journal retained its rolled-back outcome. The signed release, recovered system and subsequent installation have separate receipts in the qualification matrix.

On the open-source-only guest, the RC14 upgrade of published 0.2.0-beta stopped before creating a transaction. Offline inspection of the original disk recovered the same one-file stock-review report produced by an independent signed inspection after reboot. Dashboard contained a single pending local signature. The earlier disk retained the signer's publication receipt. It records a rollback in progress and identifies the active signature as the newly published candidate and the pending signature as its predecessor. Both signatures verified with the protected site key. Each covered all 267 files in the retained approved inventory. This run reached no candidate power-cut boundary.

The source correction verifies both envelopes and the actual installed files during inspection. After durable transaction preparation it reacquires the site's signing lock, preserves the pending directory outside the module and repeats the ordinary inventory check. The site key supplies identity and the independently approved inventory supplies the expected hashes. The regression fixtures also exercise a process exit after successor preparation, a separate workspace filesystem, and a retry after native ownership maintenance. The native run on the corrected signed candidate is tracked separately.

The private publisher-signed RC15 installer then ran on a fresh branch of that same failure disk. Its 71-second read-only inspection preserved the two original signatures and the existing transaction. Upgrade committed in 320.64 seconds and all 16 Doctor checks passed. The protected quarantine receipt identified the original published signature, and the moved pending file retained its original inode and hash. The three historical batches, four recordings, protected settings, recovery keys and five maintenance jobs survived. The guest also retained its independent administrator cron entries.

**RC05 recovery verified after a guest power cut during final verification.** A killed child, a journal error and a hard VM power-off exercise different persistence boundaries. Passing a shell signal fixture establishes only the path that was exercised.

The guest harness records the reached generation/stage before a power cut and checks recovery after reboot. Fixture results cover an interrupted journal rename, uncertain commit and repeated restoration. After reboot, the boot ID had changed and the transaction still recorded post-install verification. A fresh invocation exited 3 and gave the exact recovery path. Explicit authenticated recovery exited 0 and recorded `rolled_back`. Settings, schedules and the four distinct system recordings matched their baseline. Other interruption points and recovery interrupted a second time remain open. On RC08 the guest was powered off during fsync of the commit journal’s temporary file on XFS. After reboot the original journal still recorded a mutating transaction. Its first post-recovery comparison stopped at a crontab digest difference. Authenticated recovery rolled back. The subsequent RC08 retry reached desktop stream validation and failed with HTTP 503. A successful-authentication accounting shard on ext4 was empty after the power cut while the separate failure ledger remained valid. The retry exited 1 and rolled back. RC09 syncs the successful-counter update before and after replacement, and narrowly handles an expired empty successful-request shard for an authenticated account. The independent failure ledger continues to enforce authentication limits. The corrected counter, state storage and HTTPS fleet passed 75 isolated cases. A separate 63 cases exercised installer error classification and persistence. The exact post-crash retry is a separate gate. Subsequent lifecycle checks now require the exact signed package/installer identity, the expected served version and a new committed journal. Sixty-eight isolated tests and six native-controller fixture cases passed. The new checks reject an older committed journal, a different same-version artifact or a stale served release. The registered interruption suite passed all 42 tests, including four abrupt process-kill points around commit publication. These process kills do not establish the effect of power loss on a guest filesystem or a storage controller.

Released `slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py:127`, `tools/install_release.sh:848`. Candidate [qualify_installer_vm.py line 360](../tools/qualify_installer_vm.py#L360), [qualify_installer_vm.py line 420](../tools/qualify_installer_vm.py#L420).

### SLL-INST-021 · Served PHP versus simulated configuration

**Existing live gate verified and strengthened.** Passing the CLI interpreter with an Apache ini file did not establish the active FPM pool settings. The release already included a final HTTP check.

Native Debian PHP 8.2.36 mod_php returned HTTP 200. A separate PHP-FPM pool with exec disabled returned HTTP 503 and identified that missing function. Unreviewed SAPIs and a different Apache patch level are outside that observation.
The updated production PBX served the installed 0.2.0-beta through PHP-FPM 8.2.36 on qualified local HTTPS port 443. Asterisk 22.12.0 had SIP NOTIFY loaded. Six isolated candidate suites passed with zero skips. The recent Framework Composer refresh retained version 17.0.34 while 951 paths differed from its enrolled source. A separate offline reconstruction reproduced all 7,642 Composer files, including the previously enrolled site overlays. The candidate verified the independently rebuilt inventory and prior web state in a private registry. The recorded inventory digest can be reviewed by the administrator before any future enrollment. The installed 0.2.0-beta helper and the corrected 0.2.1-beta helper both accepted the explicit pinned review in a private registry. The corrected helper additionally checks the complete approved Composer directory. The production trust pointer retained its original value. A later Scribe FPDI update from 2.6.1 to 2.6.10 changed only that module’s library. All 56 installed library files matched the independently sourced archive. Neither SLL nor Framework locked this dependency. After the PHP-FPM reload, the installed SLL passed its live runtime check. Repeat private-registry verification passed with the Framework helper bytes authenticated in both RC08 and RC09. The actual RC09 installer subsequently exited 0 in inspection mode after 68.25 seconds on the updated production PBX with the pinned Framework review. It verified rollback eligibility from the currently installed release and found zero Framework differences against that review. SLL remained at 0.2.0-beta on that host. Its installed Doctor passed 15 of 16 checks. The SLL release and Dashboard matched their trusted inventories. The previous Framework enrollment differed from the independently reviewed site update, accounting for the remaining check.

Native Apache startup was exercised with prefork, event and worker MPMs. Event and worker loaded the actual packaged PHP 8.2 FPM Apache configuration and qualified only the administrative listener.

Released `tools/install_release.sh:8801`, `tools/install_release.sh:10657`. Candidate [install_release.sh line 9425](../tools/install_release.sh#L9425), [install_release.sh line 11181](../tools/install_release.sh#L11181).

RC09 still reported a healthy served runtime with PHP `fsync` disabled. On real Apache/PHP 8.2.36 the authorized desktop request returned 503, while the simulated profile, HTTP runtime probe and Doctor all passed. The enabled control returned 200. RC10 adds both `fsync` and `sodium_crypto_pwhash` to the required web capabilities and reports missing functions through the live probe and Doctor.

### SLL-INST-022 · Vendor PHP security floors

**Stale reviewed PHP floor confirmed and updated.** The October PHP floor matched the reviewed October Debian fix. A later Bookworm security advisory qualified 8.2.36-1~deb12u1. A version suffix on a custom build cannot attest to evidence for a backport.

The staged and served policies now carry reviewed patch floors and vendor package evidence. Tests rejected an older FPM beside a healthy CLI and exercised unreviewed branches and suffixes. The installer does not alter an administrator package hold. [Debian fixed package evidence](https://security-tracker.debian.org/tracker/DLA-4916-1) · [Debian backport policy](https://www.debian.org/security/faq)

Released `slsmassnotifyserver/bin/sls_mass_notify/php-security-policy.json:2`, `tools/install_release.sh:8801`. Candidate [php-security-policy.json line 5](../slsmassnotifyserver/bin/sls_mass_notify/php-security-policy.json#L5), [install_release.sh line 9339](../tools/install_release.sh#L9339).

### SLL-INST-023 · Residue and retry admission

**Candidate retry budget regression confirmed and corrected. The RC07 retry succeeded after repeated baseline failures.** The new diagnostic fields initially invalidated the proof used to reduce storage reservation for ordinary completed fresh-install rollback. A subsequent attempt on a small host could therefore be rejected.

The capacity reader validates the exact optional incident schema. In 26 isolated completed-journal iterations, the next begin retained 21 ordinary directories and zero package snapshots. Sixteen mandatory voice/config files account for 505,356,850 bytes. Ten native failed installs of 0.2.0-beta retained four distinct recording rows and left no SLL cron entries. RC07 subsequently completed a successful retry on the reconstructed guest and registered five distinct maintenance jobs.

Released `slsmassnotifyserver/bin/sls_mass_notify/sls_resource_capacity.py:757`, `slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py:877`. Candidate [sls_resource_capacity.py line 386](../slsmassnotifyserver/bin/sls_mass_notify/sls_resource_capacity.py#L386), [sls_install_transaction.py line 851](../slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py#L851).

### SLL-INST-024 · Mid-transaction disk and inode exhaustion

**Exclusive-create evidence loss confirmed and fixed; resource-pressure matrix open.** Headroom can disappear between admission and commit. A failed exclusive create could also unlink another attempt’s existing private evidence.

The corrected writers remove only their own temporaries. Isolated tests exercised ENOSPC at journal boundaries, inode pressure and retained evidence on collisions. A persistent full filesystem may prevent writing any new report. Resource exhaustion at every native mutation remains a separate acceptance gate.
The kernel returned genuine ENOSPC on a private tmpfs for both data-block and inode exhaustion. All 12 combinations of six journal transitions and two resource modes retained the complete preceding record and succeeded on retry. Both resource modes separately interrupted installation of a protected worker and static restoration. Previous worker bytes, required audio, newer live ledger and original evidence survived. Maintenance stayed disabled during incomplete restoration; retry restored the verified worker and user schedules. XFS/ext4 writeback, quota errors and vendor database failures still need distinct evidence.

Released `slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py:127`, `slsmassnotifyserver/bin/sls_mass_notify/sls_resource_capacity.py:757`. Candidate [sls_install_transaction.py line 127](../slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py#L127), [test_installer_resource_inode_boundaries.py line 78](../tools/test_installer_resource_inode_boundaries.py#L78).

The RC09 signed writer was also run against two actual exhausted tmpfs filesystems, one out of blocks and one out of inodes. Both returned errno 28 and exit 1, retained the existing journal byte for byte, and succeeded when capacity returned. These were namespace tests of the real writer.

RC20 classified a real ext4 bind mount as tmpfs when both mounts occupied the same pathname. Both signed capacity readers could reject the host before installation. RC21 pins the directory and queries its kernel mount ID, free blocks and inodes on the same descriptor. Both readers recognized the persistent ext4 directory in the native comparison. All 156 focused capacity, voice and inode tests passed. [Capacity reader](../slsmassnotifyserver/bin/sls_mass_notify/sls_resource_capacity.py#L2106)

On the reconstructed FreePBX guest, RC21 reached block exhaustion on the dedicated ext4 journal volume during publisher and stock approval. The signed installer exited 1 in 103.22 seconds and safely abandoned the unactivated transaction. A new installation committed on the same guest and passed all 16 health checks.

### SLL-INST-025 · Installation work and resource usage

Five RC23 fresh installations recorded the following peaks and lock durations. CPU and used RAM cover the whole guest. The workspace measurement counts installer files. Root free space measures the change on the filesystem mounted at `/` from its starting value. The last column gives the sampled duration of exclusive locking for each of the scheduler and weather dispatch workers. [Qualification records](installer-0.2.1-qualification.json)

| RC23 environment | Install, s | Samples | Peak CPU | Peak used RAM, MiB | Peak workspace, MiB | Peak drop in free root space, MiB | Maintenance lock, s | Each worker lock, s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Sangoma reconstruction on port 50121 | 410.84 | 355 | 100.0% | 1,314 | 93.2 | 95.9 | 409.5 | 294.8 |
| Vendor ISO on ports 80 and 443 | 569.67 | 525 | 100.0% | 1,255 | 83.0 | 0.1 | 567.7 | 463.2 |
| Vendor ISO with PHP-FPM and TLS on port 5443 | 584.23 | 545 | 100.0% | 1,317 | 93.2 | 0.1 | 580.0 | 470.7 |
| Official open-source-only FreePBX on Debian 12 | 382.42 | 324 | 100.0% | 1,136 | 93.8 | 920.1 | 380.8 | 316.8 |
| Manual FreePBX on Debian 12 | 270.86 | 264 | 100.0% | 877 | 93.8 | 918.2 | 269.5 | 205.5 |

RC21 resource measurements cover four committed installations. CPU and memory are guest-wide. Worker times are sampled exclusive lease ownership for scheduling and weather dispatch.

| Environment | Install, s | Peak CPU | Peak used RAM, MiB | Peak workspace, MiB | Peak drop in free root space, MiB | Maintenance, s | Worker locks, s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Sangoma six-listener fresh install | 328.16 | 100.0% | 1253 | 87.3 | 312.4 | 326.4 | 234.8 / 234.8 |
| Open-source fresh install | 332.20 | 100.0% | 1017 | 83.0 | 936.4 | 330.2 | 259.9 / 259.9 |
| Open-source upgrade with a local call | 318.91 | 100.0% | 1105 | 77.4 | 359.9 | 317.2 | 251.0 / 251.0 |
| Manual FreePBX fresh install | 282.35 | 98.6% | 870 | 83.0 | 918.5 | 280.7 | 212.6 / 212.6 |

RC20 committed on the six-listener Sangoma reconstruction in 378.93 seconds. This guest used Asterisk 22.11.0, Apache 2.4.68, mod_php 8.2.36 and Framework 17.0.33.4. All 16 health checks passed on the installation using administrative port 50121. The installer retained the ten original rollback journals and four distinct recordings and installed five unique cron entries.

Across 332 samples, the largest observed workspace was 87,048,192 bytes and the largest drop in root filesystem free space was 329,670,656 bytes. The guest reached 100% CPU utilization and used up to 1,267,204 KiB of memory. The maintenance lock was held for a sampled 377.1 seconds. The scheduling and weather workers were locked for 280.4 seconds each.

On RC19 the six-listener installation took 394.97 seconds. Across 347 samples, the peak observed workspace was 87,048,192 bytes and root free space fell by up to 327,548,928 bytes. The maintenance lock was held for a sampled 393.3 seconds and the schedule and weather workers were locked for 279.1 seconds each. These are measurements from this guest.

**Redundant voice permission pass confirmed and removed; workload limits open.** A full voice dependency run ended with the same recursive permissions pass that a third separate action repeated. That third action also checked protected parents and executables.

A shared finalizer performs the required checks once, drops the proxy/CA environment and propagates failure. Final synthesis and inventory checks still run. This removes one pass per successful dependency run. Wall time, contention and call impact depend on the tested guest and workload.

Released `slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py:1094`, `slsmassnotifyserver/bin/sls_mass_notify_install_piper_voices.sh:831`. Candidate [sls_privileged_install.py line 1152](../slsmassnotifyserver/bin/sls_mass_notify/sls_privileged_install.py#L1152), [sls_mass_notify_install_piper_voices.sh line 831](../slsmassnotifyserver/bin/sls_mass_notify_install_piper_voices.sh#L831).

RC17 recorded 341 resource samples on the six-listener guest. Peak guest CPU reached 100% and used memory reached 1,272,072 KiB. The largest sampled installer workspace was 86,999,040 bytes. Root filesystem free space decreased by up to 327,483,392 bytes. The observer measured 371.0 seconds of exclusive maintenance lock ownership and 264.6 seconds each for the scheduler and weather dispatch locks.

The RC12 six-listener installation completed in 352.65 seconds. Across 325 guest samples, peak used memory was 1,330,668 KiB and the peak sampled installer workspace was 86,937,600 bytes. The maintenance lock was held for an estimated 350.7 seconds and the scheduler and weather locks for 242.7 seconds. In the OSS upgrade, two ends of a local Asterisk call kept their channel identities across the native reload and cleared normally after 310.85 seconds. SIP trunk audio quality and production call capacity were outside this test.

The RC07 customer reconstruction took 294.77 seconds from installer start to exit. Guest-level CPU, memory and free-space measurements include other guest processes. Exclusive-lock samples estimate coordination time. Native reload totals, notification downtime and live call continuity remain unmeasured.

### SLL-INST-026 · PHP privilege separation

**Named FreePBX root-bootstrap examples disproven; private root reader fallback confirmed and removed.** Dashboard, menu and backup PHP invoke the nonroot asterisk wrapper. The private settings reader does require root, and the old code could select an installed helper when trusted staging was unavailable.

That reader now requires the authenticated private stage. Other root PHP work is limited to the identified OS capability checks, parser/receipt operations and private audit path. The privilege fixtures checked UID/GID separation and missing-stage refusal.

Released `tools/install_release.sh:1515`, `tools/install_release.sh:1557`. Candidate [install_release.sh line 1571](../tools/install_release.sh#L1571), [install_release.sh line 1619](../tools/install_release.sh#L1619).

### SLL-INST-027 · Effective Apache configuration coverage

**Confirmed gaps corrected in scoped grammar; Apache-wide completeness unresolved.** Several request contexts could change the executed resource despite matching the apparent directory. The audit covered index selection, inherited authorization, fallback/redirect handling and unknown directives.

New negative tests rejected unresolved or unrecognized dispatch, unsafe internal targets and scoped denial. The supported grammar is bounded. A third-party Apache module or application-level dispatcher still requires independent evidence before a credentialed request.
An 8 MiB whitespace-only native dump formerly evaded the post-trim size check. The candidate caps bytes in the pipe before PHP allocates the full output and shares a deadline across its processes. The oversized input was rejected with a 6 MiB PHP memory limit. Real vendor FPM profiles also required four reviewed native thread-count directives and DefaultRuntimeDir. Unknown routing directives remain unqualified.

Released `slsmassnotifyserver/LocalWebProbe.php:140`, `slsmassnotifyserver/LocalWebProbe.php:185`. Candidate [LocalWebProbe.php line 180](../slsmassnotifyserver/LocalWebProbe.php#L180), [LocalWebProbe.php line 209](../slsmassnotifyserver/LocalWebProbe.php#L209).

### SLL-INST-028 · Retained diagnostic evidence

**Confirmed no bounded original-operation receipt survived rollback.** Verified rollback could clean supporting files while leaving insufficient information to identify the original failed operation.

A private terminal journal keeps the first original and first recovery incident as validated stage, category and exit code. Tests rejected invalid fields and verified a fork interrupted before rename. Failures before journal creation rely on the available installer log.

Released `tools/install_release.sh:3123`, `slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py:844`. Candidate [sls_install_transaction.py line 940](../slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py#L940), [sls_install_transaction.py line 948](../slsmassnotifyserver/bin/sls_mass_notify/sls_install_transaction.py#L948).

## Acceptance matrix

The status records the type of observation actually made. “Component passed” uses real processes in a disposable namespace. “Fixture passed” uses controlled inputs or substituted dependencies. A guest acceptance case requires the corresponding full run and signed digests.

### Apache configuration

| Case | Requirement | Current evidence |
| --- | --- | --- |
| A01 | Stock FreePBX 17 on HTTP port 80 | **Guest passed.** The signed candidate installed on the stock vendor ISO with HTTP port 80 and HTTPS port 443. The independently provisioned open-source-only FreePBX also installed on its stock port 80. Both committed and passed 16/16 installed health checks. |
| A02 | Stock FreePBX 17 with HTTPS | **Guest passed.** The native vendor ISO kept its stock 80 and 443 listeners. RC24 committed in 614.45 seconds and the host passed all 16 checks. Separate transport tests exercised TLS on each loopback family. |
| A03 | Reconstructed Sangoma administrative route on port 50121 | **Guest passed.** RC24 committed in 375.81 seconds on the six-listener Sangoma reconstruction. Its signed route selector chose only the administrative port 50121 for all four checked SLL route families. |
| A04 | Sangoma oversized-form protection with both conditions | **Component passed.** The complete ordered condition pair and exact denial qualified on the reconstructed native Apache listener. |
| A05 | Hidden-file protection and .well-known/ACME handlers | **Fixture passed.** Native FreePBX hidden file and ACME patterns were retained in the route fixture and existing authority regressions. |
| A06 | Multiple service-specific virtual hosts | **Guest passed.** The signed selector used only 50121 on both loopback families when administrative, UCP, REST, provisioning and phone-service listeners coexisted. The native restricted REST route separately returned 403 during reconstruction. |
| A07 | Stale generated administrative-port metadata | **Fixture passed.** The reconstructed generated comment says port 80. Effective listener and virtual-host evidence selected 50121. |
| A08 | Unnamed virtual host with inferred public IPv4 identity | **Fixture and guest observations.** The synthetic configuration exercised an inferred documentation IPv4 address. The real lab guest had no declared ServerName, one Apache-inferred IPv4 identity for its six ports, and a unique administrative route. The original customer’s inferred public address was unavailable for testing. |
| A09 | Saved SLL hostname differs from the inferred name | **Guest passed.** With a saved hostname different from the Apache-inferred identity, four installed route families still selected only port 50121 on IPv4 and IPv6. The conflicting-selection fixtures passed in the isolated build. |
| A10 | IPv4 and IPv6 loopback listeners | **Component passed.** Classifier and real loopback socket coverage exercised both address families, including restricted/listener mismatch cases. |
| A11 | Nonstandard HTTPS port | **Guest passed.** The high-port ISO installation committed in 535.02 seconds and passed all 16 health checks. Port 5443 served PHP-FPM over certificate-verified TLS and the authenticated desktop client successfully polled. Separate component tests cover an HTTP/S listener bound to a single address family. |

### HTTP and PHP

| Case | Requirement | Current evidence |
| --- | --- | --- |
| H01 | HTTP 200 with correct SLL runtime JSON | **Component passed.** Actual mod_php returned a healthy, identified SLL runtime object. |
| H02 | HTTP 200 with unrelated HTML | **Component passed.** Two local listeners exercised unrelated HTML followed by valid SLL output. |
| H03 | HTTP 200 with malformed JSON | **Fixture passed.** The selection matrix rejected malformed response bodies and reported the format failure. |
| H04 | HTTP 503 with valid SLL diagnostics | **Component passed.** The actual PHP-FPM pool with exec disabled returned 503 and identified the missing capability. |
| H05 | HTTP 503 with unrelated HTML | **Fixture passed.** The response matrix distinguished unrelated HTML from a genuine SLL runtime failure. |
| H06 | HTTP 301 and 302 redirects | **Fixture passed.** Both status codes were categorized by the matrix; cURL redirect following stayed disabled. |
| H07 | HTTP 403 and 404 | **Fixture passed.** Both statuses were covered in response classification; the service-specific native route also produced a real 403. |
| H08 | HTTP 500 PHP failure | **Fixture passed.** The classifier handled a 500 response. This covers the response without requiring a crashing production PHP extension. |
| H09 | Connection timeout and refusal | **Fixture passed.** Connection refusal and exhausted shared deadlines were distinguished in bounded protocol tests. |
| H10 | Unrelated first candidate, valid second candidate | **Component passed.** Two independent loopback listeners yielded the expected valid SLL result. |
| H11 | Conflicting valid SLL responses | **Component passed.** A healthy listener and a genuine failing 503 did not produce a success. The summary carried the conflict flag. |
| H12 | Unexpected served module version | **Fixture passed.** The runtime and archive tests rejected stale identity; the wire code derives the expected version from authenticated evidence. |
| H13 | Missing required PHP extensions or functions | **Component passed.** The native FPM-only exec override produced the expected failure; individual extension and function entries were also exercised in the matrix. |
| H14 | PHP execution under the wrong user | **Component passed.** A disposable PHP process running with the wrong identity reported web_runtime_must_run_as_asterisk; no UID or username was emitted. |

### Security regressions

| Case | Requirement | Current evidence |
| --- | --- | --- |
| S01 | Unconditional catchall denial | **Fixture passed.** The existing unscoped [F,L] denial remained unqualified. |
| S02 | Modified Sangoma condition sequence | **Fixture passed.** Altered conditions, thresholds and attached-rule forms were rejected outside the reviewed grammar. |
| S03 | OR-linked conditions | **Fixture passed.** An OR link failed the required adjacent AND condition proof. |
| S04 | Unexpected rewrite flags | **Fixture passed.** Variations outside the approved denial and termination flags failed route qualification. |
| S05 | Remote proxies and unapproved handlers | **Fixture passed.** The authority and precedence suites rejected unqualified forwarding and handler destinations. |
| S06 | Ambiguous virtual-host precedence | **Fixture passed.** Conflicting bindings and ambiguous authorities were rejected by the route model. |
| S07 | Credentials withheld from unrelated services | **Component passed.** Initial service selection and a generation change were exercised with synthetic credentials in isolation. The remaining live change window is documented in finding 008. |
| S08 | Redirect following stays disabled | **Component passed.** Real loopback transport tests exercised blocked redirects and the closed authorized destination set. |
| S09 | Headers and response bodies excluded from diagnostics | **Fixture passed.** A secret-bearing synthetic frame was rejected and checked against worker output, terminal and protected log. |
| S10 | Unknown routing directives | **Fixture passed.** New tests rejected unreviewed dispatch, authorization, handler and underscore directive forms. Apache-wide grammar completeness remains open. |

### Installation lifecycle

| Case | Requirement | Current evidence |
| --- | --- | --- |
| L01 | Full fresh installation on the reconstructed customer configuration | **Guest passed.** RC24 installed on the reconstructed administrative port 50121 after ten published 0.2.0-beta rollbacks. It committed, passed all 16 health checks, and installed two root and three Asterisk maintenance schedules. |
| L02 | Retry after a failed 0.2.0-beta rollback | **Guest passed.** All ten original rollback journals survived the signed RC24 installation on the same six-listener reconstruction. The independent native installer observation recorded exit 0 and a newly committed transaction. |
| L03 | Upgrade from a supported prior release | **Guest passed.** The signed upgrade from published 0.2.0-beta committed on open-source-only FreePBX in 322.13 seconds after offline recovery. The installed 0.2.1-beta passed all 16 checks. |
| L04 | Repair Installation | **Guest passed.** The native application account queued Repair and the normal cron worker completed it in 98.72 seconds. The three seeded closed batches survived and all 16 installed checks passed. |
| L05 | Interrupted installation and automatic rollback | **Guest passed.** Real VM power cuts interrupted installation of the maintenance schedules and interrupted recovery itself. The candidate recovered across reboot, preserved the terminal journal, and successfully installed on retry. The package-specific matrix lists each measured boundary. |
| L06 | Existing recordings and delivery history preserved | **Guest passed.** The three seeded closed batches and four native recordings matched across the OSS upgrade power cut, recovery of 0.2.0-beta, and committed 0.2.1-beta retry. The queued Repair and default uninstall separately preserved seeded history. |
| L07 | Maintenance schedules restored correctly | **Guest passed.** Signed recovery and the subsequent upgrade preserved independent cron entries under both root and asterisk. The committed installation had two unique root and three unique Asterisk SLL jobs. Uninstall removed the five managed jobs. |
| L08 | Signed bootstrap verification | **Artifact verified.** The RC26 private release passed publisher verification. Its bootstrap verifier accepted the authentic installer and rejected modified bytes. All 2,618 packaged files matched the frozen build. Public distribution was outside this test. |
| L09 | Clean uninstall | **Guest passed.** RC24 default uninstall on open-source-only FreePBX removed SLL registration, active runtime, schedules and routes. The native PBX web interfaces remained healthy, and configuration, keys, four recordings and three closed phone batches survived. |
| L10 | Regression on the three previously working PBXs | **One of three verified.** The designated PBX completed the final signed upgrade. The two other previously working installations were unavailable. |

## Outstanding operational evidence

A complete release qualification must identify the tested archive, installer and bootstrap digests, independent provisioning method, Framework/Asterisk/Apache/PHP versions, useful host characteristics, test outcome, and retained evidence. Complete both System Admin profiles, default and custom communications, fresh and existing state, offline recovery, interrupted recovery and concurrent workload. For resource-pressure and performance tests, record the actual boundary, elapsed time, capacity and observed effect on running services.

Three historical PBX successes and the customer’s failure identify important configurations. Repeat qualification on equivalent disposable guests and keep any operator-collected target evidence separately attributed. Physical delivery, unrestricted third-party modules and every future package version remain outside the current coverage.
