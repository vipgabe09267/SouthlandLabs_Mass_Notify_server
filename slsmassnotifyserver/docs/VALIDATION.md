# Automated validation

Browser dependencies are mandatory in the source CI workflow. New 0.1.7 cases
exercise subscriber worker registration under the production CSP and actual
POST navigation to a separate synthetic IdP origin. Missing browser tools fail
required qualification; these fixtures make no production login requests.

Dashboard browser checks also require a local public jQuery asset through `SLS_UI_JQUERY`. CI installs Debian's `libjs-jquery` and supplies `/usr/share/javascript/jquery/jquery.min.js`. This fixture dependency does not add or replace the PBX's jQuery installation.

The VM controller retains a private report on prerequisite failure and bounded
logs on scenario failure. It supports fresh installs and 0.1.4 through 0.2.5
upgrades, early preparation power
loss, repair, removal and purge. Controller tests are not successful full PBX
VM runs. See the [qualification matrix](QUALIFICATION_MATRIX.md).

`.github/workflows/validation.yml` runs on pushes, pull requests and manual dispatch. It uses a disposable Debian 12 container on a GitHub-hosted runner, read-only repository permissions and a pinned checkout action with persisted credentials disabled. It receives no PBX credentials, release-signing keys or deployment access and does not publish artifacts or install to a PBX.

`tools/lint_source.sh` checks PHP, shell and Python syntax and the mirrored documentation. `tools/run_isolated_tests.sh` discovers the behavior/failure suites registered in the release build, then masks PBX state and sockets with disposable mount, network and PID namespaces. Privileged container access is required for those namespaces and is confined to the disposable runner. Do not run CI on this production PBX as a self-hosted runner.

Run focused suites while developing; run the complete registered set before a candidate release. Register new meaningful behavior tests in `tools/build_tgz.sh` so both CI and release preparation exercise them. A signing step is deliberately absent from CI.

Each suite prints its elapsed time and a result. A partial suite reported one or more skips. Review those cases in the job summary and run them where the prerequisites are available. For a required set, use `bash tools/run_isolated_tests.sh --require-complete tools/test_desktop_app_compat.py tools/test_desktop_qualification.py`. A skip, failure or timeout makes this command fail. Both signed and unsigned archive builds require a reviewed desktop checkout.

### Repeated stability checks

Run `bash tools/run_isolated_tests.sh --stability --repeat 2` with the reviewed desktop client. The profile stops at the first failure, timeout or reported skip. It covers desktop polling and streams, panic confirmation, phone fan-out, scheduled and incident delivery, weather queues, cleanup, backups and replay protection. Review the fleet latency, memory, CPU and presence results alongside the Asterisk channel counts.

For a longer run on a disposable lab machine, replace `--repeat 2` with `--hours 48`. The last round finishes before the runner exits. Each test gets fresh state. Keep a separate PBX running under sustained load to measure growth between cycles, collector and database recovery, and delivery after network outages. Record the package hash, client revision, platform and skipped checks for each run.

## Rebuild the standalone installer

The checked-in `tools/install_release.sh` is the standalone release script. Edit its shell sections under `tools/installer/`. The builder includes the module’s Apache inventory and resource checks directly from `sls_apache_probe_inventory.py` and `sls_resource_capacity.py`. No source fragments are needed on a PBX.

Review the version and archive digest in `00-options.sh.in` against the candidate package. Keep the published recovery pins intact. Run these commands from the repository root.

```sh
python3 -I tools/build_installer.py --write
python3 -I tools/build_installer.py --check
```

The builder checks shell syntax before replacing the script. The release build rejects a script that differs from these inputs. Review the resulting diff before signing.

## Desktop compatibility

The validation workflow requires the 1.0.17-beta desktop source at commit `8dc6566dd43e72146170ebf24422fcfaf11ede05`. It runs seven suites including desktop audio and live paging in an isolated network. The client tests use CPython 3.14.9 with pinned tools separate from the PBX runtime. A missing client or incomplete checkout fails the workflow.

Cross-repository desktop qualification uses a reviewed checkout supplied in
`SLS_DESKTOP_APP_SOURCE`; set `SLS_DESKTOP_APP_REQUIRED=1` to fail instead of
skipping when it is absent. The adapter supports the current consolidated
contract suite and the earlier separate suites, and rejects incomplete source
trees before running them. If the client requires a different Python version,
set `SLS_DESKTOP_PYTHON` to its reviewed absolute interpreter path and provide
private dependency directories through `SLS_DESKTOP_PYTHON_PATH`. The fixture
does not install a runtime or change the PBX Python environment. These tests
exercise client transport contracts, not a Windows GUI or physical display.

Portal HTTP regressions complete federated local MFA with a private production
settings method and recheck grants revoked before or during session creation.
Protocol signature and replay fixtures remain separate from this final session
boundary check.

XML regressions reject document types and internal entities in UTF-8, UTF-16
with a byte-order mark, and explicit little-/big-endian UTF-16. Positive cases
retain valid module identities and namespaced Lightning schema/strike parsing
in each encoding. PHP SAML and CAP paths also check the parsed document type;
their raw-byte filters are not their only declaration defense.

Concurrency regressions cover simultaneous first-directory creation with valid, linked and non-directory replacements; shared desktop limiter reads with exclusive write revalidation; and receipt retry after lock contention. Browser checks complete obsolete HTTP 200 and 401 responses after a new display login and verify that its session and cursor survive. Recording checks retain case-sensitive names and model an unavailable G.722 decoder. Uninstaller checks verify that help and unsupported arguments cannot reach host operations.

Media-policy qualification starts a separate Apache/mod_php instance inside the private network namespace with dummy configuration and files. It exercises both normal URLs and legacy API prefix aliases, exact image/XML bytes, HEAD requests, network/proxy enforcement, expiry, and failures. Apache and PHP packages are installed only in the disposable CI container; the test does not reload or reconfigure a production web service.

Location/geography suites exercise inherited and overridden coordinates, age exclusions, date-line and boundary selection, explicit coordinate/exclusion review, revision conflicts, frozen audiences and reused desktop identities. The actual page controller is checked for CSRF, bounds and action dispatch, and deterministic editor fixtures cover large desktop catalogs. Responsive map interaction remains an explicit release acceptance check in a supported browser; the deterministic PHP/Node gates do not qualify it. That check sends no notifications.

CI does not prove handset behavior, public-edge HTTPS operation, provider delivery, full-fleet capacity or fresh FreePBX installation/restore compatibility. Those checks remain separate acceptance gates on approved targets and disposable PBX systems. The workflow is prepared locally and requires publication of the repository changes before GitHub can execute it; no remote CI success is claimed by adding the file.

Private browser qualification also renders Dashboard, Weather, Lightning, schedules, logs, delivery details, Help, setup and incident pages at 1440 and 390 pixels. Checks cover rendering/script failures and document overflow; Help is tested with all topics expanded and native keyboard controls. The full General Settings FormData is submitted to the actual save method using private storage, verifying advertised host/ports/HTTPS, credential preservation, SMS provider selection/draft retention and resource-counter refresh. Paging, locations, operators and trigger editors have separate actual-controller workflow checks. These private fixtures use synthetic data and blocked/intercepted network requests, never production configuration writes or provider delivery.
