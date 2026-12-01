# Protected module signing and release generations

The installer enrolls the verified release and explicitly reviewed stock-module
inventories **before activating the signer**. Missing or mismatched trust refuses signing and preserves the existing
signature. The working web tree and prior local signatures cannot enroll trust.

## Installer bootstrap for older releases

The installer prepares approvals in a retained root-private workspace before changing runtime, trust pointers or maintenance. Missing stock inventories are derived from exact-version FreePBX packages authenticated by the bundled public key and pinned full fingerprint. Previous SLL files and overlays must match a publisher-verified release. Framework mapping, installer-only omissions, the previous release’s exact menu insertion and the spinner alias have specific verification rules. Unknown live differences produce a review report without enrolling trust. Existing independently reviewed inventories preserve local branding and security fixes.

Qualified Framework 17.0.33, 17.0.33.1 through 17.0.33.5, and 17.0.34 source layouts may retain the single `amp_conf/etc/init.d/freepbx.init` source copy in the module tree. Its exact known 1,619-byte contents must come from the authenticated whole vendor package. Automatic approval covers only an already-present canonical single-link regular file owned by root or the canonical native account, with owner-readable permission bits within `0664` and no extended access ACL. Metadata or ACL inspection failures need independent review. Both current and previous candidate inventories retain the file and its provenance; subsequent comparisons recheck its role. An absent file is not created, no path under `/etc/init.d` is mapped, and no source copy is executed. Earlier independently reviewed inventories retain their exact authority without automatic additions or retagging.

Use `SLS_MASS_NOTIFY_INVENTORY_ONLY=1` for preparation without activation. Offline package paths and previous-release inputs are described in [Installation](../INSTALL.md#authenticated-installation-and-recovery). Reviewed overrides use `SLS_MASS_NOTIFY_DASHBOARD_INVENTORY` / `SLS_MASS_NOTIFY_FRAMEWORK_INVENTORY` plus each matching `_SHA256` variable. Store inventories beneath root-owned, non-writable parents and independently verify their provenance and contents. Never generate an approval merely by hashing the current web tree.

Recovery captures the approved previous root runtime and canonical maintenance entries before mutation. Static restoration initially disables SLL root jobs. Only verified recovered module/Framework/Dashboard bytes and runtime permit reinstating the approved previous jobs. Failed postconditions retain recovery locations and leave maintenance disabled. Configuration and delivery history are not rewound.

## Publisher generation

Install `bin/sls_mass_notify/sls_module_trust.py` as root-owned, non-writable code.
Its default store is `/var/lib/sls-mass-notify-trust`, root-only mode 0700. Run:

```sh
/usr/bin/python3 -I /usr/local/bin/sls_mass_notify/sls_module_trust.py enroll-sls \
  --archive /root/reviewed-release/slsmassnotifyserver-0.1.5-beta.tgz \
  --manifest /root/reviewed-release/release-manifest.json \
  --signature /root/reviewed-release/release-manifest.sig
```

The helper independently verifies the embedded publisher Ed25519 key, release
identity, archive SHA-256 and module XML; rejects unsafe/duplicate archive members;
and retains exact code in a content-addressed root-only generation. Activation is
atomic. Older generations remain available for reviewed rollback. An existing
corrupted generation is rejected rather than overwritten.

## Reviewed upstream and local overlays

Dashboard and Framework require inventories derived from independently verified
upstream archives at their exact versions plus individually reviewed local
changes. Preserve legitimate branding and independently maintained security
patches. Do not download stock modules over those changes simply to get a valid
signature. The administrative inventory import deliberately requires an explicit
SHA-256 supplied after review; it does not authenticate an upstream claim merely
because someone wrote that claim in JSON.

An inventory has this shape (hashes below are placeholders):

```json
{
  "schema": 1,
  "module": "framework",
  "version": "17.0.33",
  "source": {
    "kind": "reviewed-upstream-and-overlays",
    "archive_sha256": "<verified upstream archive SHA-256>"
  },
  "files": {
    "module.xml": {
      "sha256": "<approved file SHA-256>",
      "target": "admin/modules/framework/module.xml"
    },
    "amp_conf/htdocs/admin/views/menu_items.php": {
      "sha256": "<digest of the approved Framework menu>",
      "target": "admin/views/menu_items.php"
    }
  },
  "uninstall": {
    "remove": [],
    "replace": {}
  }
}
```

Every expected installed file must be included. Framework's mapped web files use
its authentic `amp_conf/htdocs/` signature names and relative web-root targets;
this covers the menu instead of signing only its module directory. Custom
Framework mappings outside the web root require separate implementation/review;
they cannot be smuggled into arbitrary absolute targets. The helper checks exact
additions/removals in the module directory and exact bytes of all declared mapped
files. It does not claim a complete inventory of all other FreePBX modules or
undocumented extra files throughout the shared web root.

A site that updates Framework's Composer dependencies separately can mark its reviewed inventory with `"complete_framework_composer_tree": true` inside `source`. Rebuild the exact locked dependency set in isolation, compare the generated autoloader, and account for every file in `admin/libraries/Composer/`. Carry a previous local patch only after verifying its original approval and unchanged upstream base. The marker binds the complete file list, including `composer.json`, `composer.lock` and `vendor/autoload.php`. Preparation, signing, rollback and uninstall check for added and removed files in that directory. A later native Framework layout change that removes an anchor requires another independent review. A PHP package update alone does not require enrolling a new Framework inventory.

For Dashboard, `uninstall.remove` may name only its two SLL widget files; no other
file can be removed from signing coverage by uninstall mode. Current installations
register the menu in SLL module metadata and leave Framework’s menu intact. A legacy
approval may carry the exact pre-SLL menu digest in `uninstall.replace`. Migration
requires the approved file to contain the known insertion and its removal to produce
the independently approved menu.

Store the reviewed inventory under root-protected parents, then import it:

```sh
/usr/bin/python3 -I /usr/local/bin/sls_mass_notify/sls_module_trust.py enroll-reviewed \
  --inventory /root/reviewed-release/framework.json \
  --sha256 <independently-reviewed-inventory-SHA-256>
```

Each upstream upgrade and changed approved overlay requires a new reviewed
inventory. The installer must use the widgets from its verified SLL generation,
not whatever widget files happen to be installed. Inventories and release trust
are installation security state, not portable user configuration.

## Signer and uninstall behavior

The signer obtains expected hashes from the protected registry, validates the
live tree before key/signature changes, signs only expected hashes, and repeats
parity checks after publication. Unexpected PHP, Python bytecode, unsafe links,
hardlinks and special files are rejected. Only exact named non-executable
Dashboard LESS cache formats are excluded. The sole reviewed asset-link exception
is Framework spinner.gif pointing to the exact Core GIF, with its upstream digest.
Signature publication and rollback pin the module directory, compare the identity
and bytes of the signature being replaced, and preserve a concurrent FreePBX
replacement. When a competing write prevents completion, the signer retains its
root-only transaction evidence and reports the path.

A prior interrupted signer can leave a pending local signature in Dashboard or
Framework. The authenticated upgrade can preserve the whole directory after
both envelopes verify with the PBX’s protected signing key and their complete
hash tables match the retained approved inventory. It rereads the live files,
acquires the signing lock and moves the pending directory without replacing any
existing recovery evidence. Standard inventory checks then run on the module.
The private receipt and prior signature remain available after rollback.

FreePBX metadata and signature verification execute as `asterisk`. Account/home
metadata is independently checked against passwd before root ownership repair;
GPG-home permission repair rejects hardlinks/symlinks and preserves its own live
agent sockets. This matches the existing runtime's asterisk-account assumptions;
a different service-account deployment needs a separately reviewed protected
platform profile, not web-supplied account names.

Uninstall snapshots the inventory-aware signer and its protected helper before
removing runtime files. Its local-signing fallback uses the preapproved uninstall
inventory and cannot fall back to a legacy signer that trusts the current tree.
Interrupted removal may verify a mixture of the exact approved before/after
states for the two SLL Dashboard widgets and the Framework menu. This explicit
progress check neither changes approval nor produces signing hashes. Missing or
changed unrelated native files still refuse; final signing requires the complete
approved uninstall inventory.

## Privileged installation phases

Previous runtime approval separates signed source from generated Python caches.
Missing helpers may be reconstructed only from the authenticated previous
package, without overwriting existing files. Recognized CPython cache names must
correspond to a signed source and remain bounded, root-owned regular files.
Their contents are copied to root-private review evidence and removed before the
rollback snapshot; cache digests never grant execution approval. Inventory-only
preparation leaves the live runtime untouched. Changed sources and unknown files
produce `runtime-review-required.json` and stop the upgrade before maintenance
changes. Review them against authenticated sources; do not approve observed
live hashes or delete unexplained executable files to bypass the check.

`sls_privileged_install.py` accepts fixed phases: `plan`, `preflight`, `prepare`, `admit`,
`dependencies`, `activate`, and `verify`. Mutating phases require `--apply`.
There is no caller-supplied filesystem root, command, PHP payload or service name.
Before mutation the helper verifies the protected publisher generation's exact
inventory and hashes. It copies only those bytes to fixed runtime/API/media
locations. Root executable paths require root-owned non-writable ancestors;
state permission repair rejects links, special files and inode substitution.

`prepare` sets up runtime files, writable service-account state, fixed Apache and
collector definitions and log rotation. It preserves central configuration bytes,
existing audio and delivery history. `dependencies` executes only the authenticated
Piper installer, which validates every existing environment entry before executing
its interpreter. Unsafe writable/foreign-owned/hard-linked environments are refused,
not adopted by changing ownership. Only standard venv Python and lib64 links are
accepted. `activate` reloads Apache, starts the collector and finally enrolls fixed
root cron jobs. `verify` independently checks root-owned integrations and services.

FreePBX module registration, configuration migration, database access, AMI, dialplan,
SIP templates, menu/widgets, backup enrollment, user cron and reload hooks run as
`asterisk`. Maintenance admits the authenticated runtime before running root helpers
and uses these same phases for repair. Signer metadata/verification and all
uninstaller PHP/fwconsole calls also run as `asterisk`. Uninstall verifies approved
inventories before teardown and preserves reviewed branding/dependency hardening;
it does not replace Framework or Dashboard from a vendor download.

Behavioral fixtures cover the phase boundaries, activation failures, rollback,
and complete uninstall. Every deployment and upstream module update still needs
an approved baseline; test success does not approve an unknown host's files.
Interrupted upgrade and full recovery qualification require a separate disposable
PBX. A publisher check on SLL does not authorize executing mutable FreePBX modules
as root. Fresh publisher trust starts at the pinned key; existing bootstrap,
candidate staging and installed verification retain the current root-reviewed
overlap and revocations. Expired retained metadata needs an exact, time-bounded
root approval, while new candidates and revoked/expired keys remain strict.
See [publisher rotation and retained-release review](RELEASE_TRUST.md).

## Delivery coordination and configuration preservation

The installer and maintenance service share the authenticated `sls_install_guard.py`
helper. Its dedicated process holds scheduling, announcement, weather, manual-test
and all sixteen global paging leases until the parent closes its lifetime pipe.
Maintenance takes the settings mutex last. Fresh installation creates missing
configuration through the runtime-account initializer before acquiring its
ordinary settings mutex; existing configuration is never replaced by that step.

Installer and repair reloads explicitly preserve staged settings. An ordinary
administrator Apply Config retains its normal behavior. Repair verifies active
and pending configuration fingerprints and retained phone history before clearing
recovery markers. Failed checks retain the root-private baseline path in the log;
operational ledgers are never restored from that baseline. Child service and PHP
processes close the lifetime pipe so detached children cannot retain the guard.

## Dashboard hook boundary reviewed for 0.1.8

FreePBX 17's Dashboard discovers sections from its own `sections` directory and
loads each matching class from that same directory. Its hook index does not
provide an arbitrary module-local class path. SLL therefore retains its two
independently approved Dashboard files. Removing them without changing the
upstream loader would remove the dashboard announcement panel.

From v0.2.0-beta, FreePBX builds the Mass Notify menu from SLL’s own module metadata. The Framework menu template follows its approved stock or independently reviewed site version. A legacy SLL menu insertion is removed only when its provenance and expected result can be verified. See [Framework updates](INSTALLER_OPERATIONS.md#freepbx-framework-updates) for the administrator workflow.
