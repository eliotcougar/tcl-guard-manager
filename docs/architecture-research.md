# TCL protection architecture research

This document records the static-analysis basis for the experimental 0.3.x
compatibility backends. The APKs and firmware were inspected locally; no sample
was installed or executed.

## Inspected samples

| Component | Version | SHA-256 |
| --- | --- | --- |
| `com.tcl.tvweishi` | `4.00.0510` | `9778302BEBF2AE15ED87B329E8BE65885A950051F40C6C126BC946D5170A3CEA` |
| `com.tcl.guard` | `1.01.00_4c1b457_220407` | `E693CA30D6D50033BE1DBCCD9616E4F8D8C230C8F6E3E0F9697B19DE95198C9A` |
| `com.tcl.guard` | `1.01.09_11efb92_240320` | `5C5FB62BAF8341FFE5CE6A429F0E1099D4113B9C983EBD619AE7ECA48A2AED3C` |
| `com.tcl.guard` | `2.10.00_c3e2894_260116` | `316E295F5A1ADC3A79593A7F147D8682E606C8E6B6490088B6526BC3B78BC33C` |
| `com.tcl.guard` | `3.00.00_53c7d82_260311` | `C299484A9D0299B92E8B59CE83F8235433EF6702EAC4F1CD0DF81F89AF318942` |
| `com.tcl.guard` | `3.00.00_4973589_260116` | `F9E183B185AFBE23B623B09B87BE039F3FD127E08BAD72CBDE72B68BC224B6E9` |
| `com.tcl.appstatecontroller` | `1.01.0107` | `B9679F5931DB414807AADC8B49A5F64B4D93B39C42292E9A2686BDCC5DF9219C` |

The 1.01.09 hybrid components came from `V8-R75PT01-LF1V189`; the 2.10
system components came from firmware `V8-T653T01-LF1V643`; the 3.00/R75
components came from `V8-R75PT01-LF1V618`; and the second 3.00 sample,
provider, framework, system-server extensions, and factory policy came from
`V8-T800T02-LF1V157`.

## TGuard 1.x

The app declares the exported, direct-boot-aware service
`com.tcl.guard/.memorymanager.TGuardService`. Its dump handler accepts a field
name and replacement value through a generic reflection setter. The
`mKillWhiteList` field is a package list.

This API replaces the whole in-memory list. The manager therefore requires a
successful non-empty read, merges selected packages into the existing set,
rereads the list just before replacement, then verifies every submitted
entry, including the pre-existing ones. A single malformed entry blocks
replacement even when other entries are valid.

The Android 11 hardware bugreport also showed TGuard observing
`content://com.tcl.config.ConfigProvider/TGuardMemoryManager`. TGuard 1.01
loads the `KillWhiteList` entry from that module synchronously during service
initialization, before registering its change observer. Version 0.3.2 merges
the current live whitelist and selected packages into this persistent row,
then verifies both the row and the live dump endpoint. This removes the need
for Guard Manager's boot receiver to win a startup race against TGuard.

## TGuard 2.10 and T653 firmware

The 2.10 APK retains client code that attempts to bind the action
`com.tcl.guard.memorymanager.TGuardService`, but the APK does not declare a
matching service component.

The firmware moves memory-reclamation primitives into a Binder service named
`tguard`, implemented by `com.android.server.am.TGuardService` in
`system_server`. It can reclaim memory and kill PIDs, but kill calls require
`android.permission.KILL_UID`. Its dump interface only controls logging and
does not expose a persistent ignore or whitelist collection. It is not a safe
replacement for the 1.x dump API.

The same firmware has a separate standby path:

- `com.android.server.power.StandbyProcessConfigUpdater` reads the
  `StandbyProcess` module through `android.config.ConfigGrabber`.
- `TclPowerManagerServiceEx.killBlackListApk()` calls
  `ActivityManager.forceStopPackage()` when the top package appears in
  `standbyProcessBlackList`.
- `standbyWakeLockBlackList` participates in the standby wakelock policy.

There is no positive general kill whitelist in this path. The 0.3.x backend can
only remove selected package names from those two blacklists and verify their
absence.

## TGuard 3.00 and R75 firmware

The 3.00 APK also lacks the legacy memory-manager service. Its exported
`CleanRubbishService` accepts a per-call ignore list, but invoking it performs a
one-shot cleanup and does not persist protection.

The 1.01 APK maps `com.tcl.guard.action.PermissionManager` directly to a
single permission page whose default is Camera. Its
`com.tcl.guard.action.PermissionShield` action opens the permission overview.
The inspected 2.10 and 3.00 APKs map both actions to their overview activity,
so the manager prefers `PermissionShield` and retains `PermissionManager` only
as a compatibility fallback.

R75 adds
`com.tcl.backgroundprocessmanager.TclBackgroundProcessManagerImpl` to
`system_server`. It consumes the `BackgroundProcess` configuration module:

- `backgroundProcessIgnoreList` prevents the background blacklist path;
- `backgroundProcessBlackList` is force-stopped after an app backgrounds;
- `backgroundProcesKillList` (the firmware spelling) is checked by a periodic
  process-kill pass;
- `topClassNameSkipList` is unrelated and must remain untouched.

`BackgroundProcessConfigUpdater` registers a `ConfigObserver`, so an update to
`content://com.tcl.providers.config/BackgroundProcess` is reloaded by the
system service.

The R75 `com.tcl.providers.config.ConfigProvider` is exported and declares no
read or write permission. Its `update()` method selects the row from the URI's
last path segment, updates `config_content`, and calls `notifyChange()` on that
URI. Version 0.3.x uses the shell `content` client, preserves the complete JSON
array, adds selected packages to the ignore list, removes only selected
packages from both kill lists, and requires a read-back before reporting
success.

The newer T653 ConfigProvider follows the same last-path-segment update and
notification contract. Its local/cloud loader replaces module rows only after
a higher `Version` or `Project_Version`; Guard Manager never modifies either
version row.

## Early R75 V189 hybrid

The exact recovery package `V8-R75PT01-LF1V189` identifies device `G10`,
Android 12/API 31, build timestamp 2024-06-12, and security patch 2024-02-05.
Its archive SHA-256 is
`191AA30B01CAFBD2E9A3F98AAE0B0244AFF319E346D9D2040E8BA6F90F30FE9C`.

V189 combines TGuard `1.01.09` with a newer system-server background policy,
but it does not implement either complete architecture:

- TGuard does not declare the old `memorymanager.TGuardService`; no runtime
  consumer of the factory `TGuardMemoryManager/KillWhiteList` row was found.
- `TclBackgroundProcessManagerImpl` is active and consumes
  `BackgroundProcess`. It force-stops packages in
  `backgroundProcessBlackList` after they background.
- `BackgroundProcessConfigUpdater` loads the blacklist correctly, but its
  ignore-list branch allocates a new list and then mistakenly calls `add()` on
  the original `Collections.emptyList()`. The first factory ignore entry throws
  `UnsupportedOperationException`, so `backgroundProcessIgnoreList` is never
  installed. This was checked in both decompiled source and DEX bytecode.
- `StandbyProcess` contains a blacklist and remains suitable for selected-name
  removal.
- The framework's `AppOpsManager` contains the standard 116 Android 12
  operations and no `APP_AUTO_START` or `APP_ASSOC_START`.
- Safety Guard's older auto-launch utility queries
  `BOOT_COMPLETED` receivers with `MATCH_DISABLED_COMPONENTS` (`512`) and
  enables or disables each component with
  `PackageManager.setComponentEnabledSetting()`.
- A whitelist-form `AppBootPolicy` 1.4 row is present, but no framework or
  system-server consumer was found.

Version 0.3.4 recognizes this combined signature. It keeps writing the positive
ignore entry as harmless defense-in-depth, but reports kill protection from
verified absence in the active background and standby blacklists. It excludes
the stale TGuard row from effective status, treats AppBootPolicy as dormant,
discovers the same disabled boot receivers as Safety Guard, enables them through
loopback ADB, and verifies their actual enabled state. Association is reported
as not applicable.

## T800T02 / 0013T02 V157

The exact public OTA identifies itself as
`V8-T800T02-LF1V157`, device `G09`, Android 12/API 31, build timestamp
2026-03-18, and security patch 2025-12-05. The downloaded archive's SHA-256 is
`FC445491C9A4CB088285ECD112F62196613F6FFDFDB37E8F32519A8A5AC682BE`.

This firmware is not merely an R75 guess. Its extracted components establish
the complete older, non-APEX TCL policy stack:

- `TGuard.apk` is `3.00.00_4973589_260116`.
- `ConfigProvider.apk` is version 4.0.0, runs in the `system` process, uses
  device-protected storage, is direct-boot aware, and exports
  `com.tcl.providers.config` without a provider read/write permission.
- `android.config.ConfigGrabber` in `tcl-framework.jar` queries
  `content://com.tcl.providers.config/<module>` and reads `config_content`.
  `ConfigObserver` watches the same URI.
- `BackgroundProcessConfigUpdater` in `tcl-service.jar` consumes
  `backgroundProcessIgnoreList`, `backgroundProcessBlackList`, and the
  firmware-spelled `backgroundProcesKillList`. Its
  `TclBackgroundProcessManagerImpl` calls `forceStopPackage()` from both the
  background-blacklist and periodic-kill paths.
- `StandbyProcessConfigUpdater` consumes `standbyProcessBlackList`, which
  `TclPowerManagerServiceEx` force-stops during standby cleanup.
- `TclAppBootConfigManager` consumes `AppBootPolicy`. V157's factory row has
  `procWhiteList` and `serviceStartForegroundBlackList`, exactly the
  blacklist-form schema supported by the manager.

The factory `tclconfig` data also contains
`TGuardMemoryManager/KillWhiteList`. That makes the persistent provider row
writable through the current backend, but static inspection found no V157
system-server reader for that row and it must not be confused with the TGuard
1.x live service: V157's TGuard APK does not declare
`com.tcl.guard/.memorymanager.TGuardService`. Its retained client code and
per-call cleanup ignore list are not a live-whitelist API. The current manager
still preserves and updates this row as defense-in-depth, while the confirmed
V157 enforcement comes from the `BackgroundProcess`, `StandbyProcess`, and
`AppBootPolicy` consumers above. It deliberately does not invoke the one-shot
cleanup or privileged `tguard` Binder kill methods.

TGuard's permission UI resolves both `APP_AUTO_START` and `APP_ASSOC_START`,
so the named app-op backend is also an exact match. This evidence raises V157
to strong static compatibility; hardware Apply/read-back and cold-boot results
are still required for Grade A.

## AppBootPolicy

TCL's framework adds a foreground-service decision that is independent of the
standard Android `START_FOREGROUND` app-op:

- T653-style firmware allows a background package only when
  `serviceStartForegroundWhiteList.packageName` contains it.
- R75-style firmware allows packages by default and denies only entries in
  `serviceStartForegroundBlackList.packageName`.

Version 0.3.2 detects which key is present, adds Guard Manager to the whitelist
or removes it from the blacklist, and preserves every other policy field. If a
`procWhiteList` object exists, Guard Manager is added there as protection for
firmware using automatic boot management. Unknown or ambiguous schemas are
left unchanged. V189 is explicitly excluded from effective AppBootPolicy
reporting because that firmware contains the row but no consumer.

The Android 11 ConfigProvider authority is
`com.tcl.config.ConfigProvider`; newer samples use
`com.tcl.providers.config`. Both are probed.

## Start-permission families

The later inspected `com.tcl.guard` generations use the TCL platform operations
`APP_AUTO_START` and `APP_ASSOC_START`. They are probed independently and only
set when an app requests the corresponding behavior or already has an app-op
record. V189 is the exception: neither operation exists, so 0.3.4 uses its
component-level `BOOT_COMPLETED` mechanism and leaves association unavailable.

The protected `com.tcl.tvweishi` DEX confirms vendor operation
`OP_AUTO_LAUNCH = 28`. Because numeric app-op mappings are platform-specific,
0.3.x uses operation 28 only after detecting that exact package, and verifies
the result with another `appops get`. No association-start or writable
kill-whitelist API was found.

## AppStateController

`com.tcl.appstatecontroller` is a package enable/disable policy engine, not a
process killer. Its service is non-exported and returns no Binder. Its
package-change receiver adds newly installed/replaced or newly enabled packages
to an internal enable-list database.

Version 0.3.6 reads Android's disabled package list once per cycle for
user 0 and checks exact `package:` lines for every managed app. Apply and
monitoring issue `pm enable --user 0` only when a managed package is
disabled, then check its state again. Changing a
running app from its default state to explicitly enabled can terminate its
process. The manager therefore skips speculative enrollment requests for
already-enabled apps. The private controller database cannot be read.

## Runtime safety rules

- Detection is primarily endpoint-based. A known APK version is used only as a
  fallback inside the matching early-R75 provider architecture.
- A malformed provider row blocks policy writes.
- Unknown JSON objects, keys, and unrelated package entries are preserved.
- Every provider, whitelist, and app-op write is read back.
- Unsupported feature cells are neutral rather than permanently failed.
- `tguard` kill methods and one-shot cleanup services are never invoked.
- Real-device validation is still required for every vendor architecture.
