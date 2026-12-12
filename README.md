# TCL Guard Manager

TCL Guard Manager is an unofficial Android TV companion for compatible TCL
televisions. It keeps user-selected apps out of the OEM process-killing paths
that can be controlled safely, applies relevant background-start permissions,
and exposes Android's hidden always-on VPN controls in a remote-friendly
interface.

The app was created for software such as VPN clients that must remain available
in the background but may otherwise be unloaded when a TCL TV is low on memory.
It always protects itself and can protect any additional installed apps chosen
by the user.

> [!IMPORTANT]
> TCL Guard Manager relies on undocumented TCL interfaces that may differ
> between TV models and firmware releases. It is not affiliated with or
> supported by TCL. Read [Compatibility and limitations](#compatibility-and-limitations)
> before installing it.

Version **0.3.6** is an experimental maintenance release. It detects
capabilities at runtime rather than assuming that every `com.tcl.guard` package
contains the same service.

**TV and firmware support:** see the
[model/firmware compatibility matrix](docs/tcl-tv-firmware-compatibility.md).

## Features

- Supports the legacy TGuard in-memory `KillWhiteList`, TCL's newer
  `BackgroundProcess` system policy, the older `StandbyProcess` system policy,
  TV Safety Guard's numeric auto-launch operation, and AppStateController's
  package-enable path.
- Supports the early R75/V189 hybrid by removing selected apps from its active
  background and standby blacklists and repairing disabled `BOOT_COMPLETED`
  receiver components.
- Persists the TGuard 1.x kill whitelist through both known TCL ConfigProvider
  authorities so TGuard can load protected packages before third-party boot
  receivers run.
- Repairs TCL's separate `AppBootPolicy` for managed packages, supporting
  both foreground-service whitelist and blacklist firmware variants.
- Preserves unrelated OEM policy data and refuses to write malformed or
  unparseable configuration.
- Enables TCL's `APP_AUTO_START` and `APP_ASSOC_START` app-ops only where the
  selected app requests the corresponding behavior.
- Adds protected apps to Android's device-idle allowlist.
- Selects an installed `VpnService` as Android's always-on VPN, with optional
  lockdown mode.
- Offers independent **Start early at boot** and **Monitor OEM protection every
  15 seconds** controls. Both are off by default.
- Shows the detected TV model, Android version, installed TCL protection
  packages and versions, detected architecture, repair count, latest cycle
  time, and per-app protection state.
- Opens TCL Guard's exported permission overview when the installed TGuard
  generation provides it.
- Provides TV-oriented app and VPN pickers with icons, clear D-pad focus, and
  Left/Right shortcuts to **Cancel** and **Save**.

Application ID: `com.eliotcougar.tclcompanion`

## Requirements

- Android 7.0 or newer (API 24+).
- A compatible TCL Android TV or Google TV. Known package families are
  `com.tcl.guard`, `com.tcl.tvweishi`, and
  `com.tcl.appstatecontroller`.
- Developer options and USB debugging enabled on the TV.
- TCL firmware that exposes the local ADB endpoint on `127.0.0.1:5555`.

Root access, a Google account, and a continuously connected computer are not
required. The initial local ADB connection does require one RSA authorization
on the TV.

## Install and configure

1. Install the TCL Guard Manager APK.
2. Open it once. Android does not deliver boot broadcasts to a newly installed
   package until the package has been launched.
3. Enable **Developer options** and **USB debugging** on the television.
4. Use **Choose protected apps** to select anything that should remain loaded.
5. Optionally choose an installed VPN and enable lockdown mode.
6. Select **Apply now**, then approve the RSA debugging prompt shown by Android.
7. Select **Apply now** again, or use **Verify current status**, to confirm all
   requested protections.
8. Enable early boot and/or 15-second monitoring only if you want those
   background behaviors.

The two background controls are independent:

- **Start early at boot** requests direct-boot delivery and runs a protection
  cycle as soon as Android allows it. With continuous monitoring disabled, the
  service stops after a full cycle verifies all requested protections.
- **Monitor OEM protection every 15 seconds** keeps a foreground service active
  and restores the detected writable OEM policy. It can start at normal boot
  without enabling the early direct-boot option.

Neither background mode runs until **Apply now** connects to local ADB.
With both switches off, boot broadcasts, app updates and opening the app
do not trigger automatic policy changes. **Verify current status** is read-only.

## Status table

When a check fails, the summary shows up to three issues, including the
affected packages or policy modules. The compact status table reports the
most recent full verification.

| Column | Meaning |
| --- | --- |
| Running | A process for the app was present in the latest Apply/Verify snapshot |
| OEM | Protected by every detected writable OEM process policy |
| Boot | The TCL auto-start app-op is allowed or the required boot receivers are enabled |
| Association | TCL association-start app-op is allowed |
| Battery | Present in Android's full device-idle allowlist |
| VPN | Selected as Android's always-on VPN |

A green check means active, a red cross means missing, and a gray circle means
the protection does not apply to that app. The 15-second monitor updates its
cycle timestamp and OEM repair result, but it intentionally does not refresh
the **Running** process snapshot. The open screen updates when a new report
arrives and keeps the focused row selected.

## How it works

TCL Guard Manager checks and repairs protections locally on the TV.

1. **Immediate provider protection.** Explicit Apply and authorized background
   cycles use `ContentResolver` to update existing `TGuardMemoryManager`,
   `BackgroundProcess`, `StandbyProcess`, and `AppBootPolicy` rows. With early
   boot enabled, the receiver queues the first direct attempt before requesting
   the service. Seven more attempts follow over 2.25 seconds to catch providers
   that are still starting. The receiver does not block the main thread on a
   provider query. Manual Apply and ordinary monitoring use one direct pass.
2. **Capability-driven loopback ADB.** The full cycle connects only to
   `127.0.0.1:5555`, probes the legacy Guard service, both known TCL provider
   authorities, and every supported policy module, then applies only the
   detected subset. The monitor keeps its ADB connection open between checks.
   Each monitor cycle reuses rows
   verified directly in that cycle and falls back to shell probes where needed.
   Missing providers are probed again on the next cycle.
3. **Read, merge, write, verify.** Provider JSON is never replaced from a
   template. The manager preserves unknown keys and OEM entries, changes only
   the selected package membership, updates the existing row, and reads it
   back. Multiple rows, ambiguous policies, duplicate managed lists and
   malformed package arrays are rejected before writing.
4. **Independent Android/TCL controls.** After process policy, the full cycle
   verifies applicable TCL start app-ops—or actual `BOOT_COMPLETED` receiver
   state on early R75—Android's device-idle allowlist, and the selected
   always-on VPN and lockdown secure settings. The manager reads the disabled
   package list and battery allowlist once per check, then reads them again
   after any changes. It skips writes for settings already in the desired state.
   A change of VPN provider must be confirmed before setting lockdown.

Package names are validated, and the user interface exposes no free-form shell
input.

The immutable **OEM protected** rows are inferred from the first successfully
parsed legacy whitelist or `BackgroundProcess` ignore list before mutation. TCL
exposes no provenance flag, so the manager records pre-existing packages after
subtracting its own package and every package it has ever managed. Newly
observed protected entries are added to this persisted OEM baseline. Deselected
user packages remain in managed history and therefore cannot later be mistaken
for OEM entries. The broken V189 ignore list is excluded from this inference,
so dormant factory data is not presented as active OEM protection.

The direct-boot receiver requests priority `1000`. Configuration and the
generated ADB key live in device-protected app storage. The notification
channel is created during interactive setup. The boot service calls `startForeground()` before reading preferences or doing
other synchronous system work, and reasserts foreground state on every
explicit start. Unchanged monitor summaries do not repost the notification.

**Start early at boot** and **Monitor OEM protection every 15 seconds** remain
separate, opt-in controls. The first requests a one-shot full cycle at locked
boot. The second keeps the foreground service alive. Monitoring switches to
lighter OEM checks only after full verification succeeds. A successful
interactive Apply satisfies that requirement and starts the 15-second timer.
Failed connections and incomplete full cycles retry with delays from 15 seconds
to 5 minutes.
If the Guard endpoint is still starting, delays range from 2 seconds to 1
minute. A rejected or timed-out RSA handshake pauses automatic work. Use
**Apply now** and approve the prompt to resume it.

## Compatibility matrix

| Detected architecture | Persistent process protection | Start permissions | Other supported features |
| --- | --- | --- | --- |
| TGuard 1.x with `memorymanager.TGuardService` | Persists `TGuardMemoryManager/KillWhiteList`, then verifies the live `mKillWhiteList` | Named app-ops plus Guard Manager self-protection in `AppBootPolicy` | Battery and always-on VPN |
| Early R75/V189 hybrid | Adds the requested entries to the provider ignore list as defense-in-depth, but determines effective protection from removal from the active `BackgroundProcess` and `StandbyProcess` blacklists | Discovers disabled `BOOT_COMPLETED` receivers with the same package-manager flag used by V189 Safety Guard, enables them through ADB, and verifies their enabled state; association is unavailable | Battery and always-on VPN; dormant TGuard/AppBoot rows are not reported as enforcement |
| TGuard 3.x / R75 `BackgroundProcess` | Adds to `backgroundProcessIgnoreList`; removes selected packages from `backgroundProcessBlackList` and `backgroundProcesKillList` | Named TCL app-ops | Battery, always-on VPN, optional Standby policy |
| TGuard 3.x / T800 multi-policy | Applies the `BackgroundProcess` and `StandbyProcess` protections and also persists the available `TGuardMemoryManager/KillWhiteList` row as defense-in-depth; no legacy live service is expected | Named TCL app-ops plus blacklist-form `AppBootPolicy` | Battery and always-on VPN |
| TGuard 2.x / `StandbyProcess` | Removes selected packages from standby process and wakelock blacklists; no positive general kill whitelist was found | Named TCL app-ops | Battery and always-on VPN |
| Modern TGuard without a writable policy row | Not available; shown neutral | Named TCL app-ops when available | Battery and always-on VPN |
| `com.tcl.tvweishi` | No writable kill whitelist found | Numeric vendor op `28` (`OP_AUTO_LAUNCH`), only after package detection | Battery and always-on VPN |
| `com.tcl.appstatecontroller` | No exported internal whitelist API | Re-enables disabled packages and verifies the result without interrupting already-enabled apps | Combined with any architecture above |

The known policies are probed through both
`content://com.tcl.config.ConfigProvider/` and
`content://com.tcl.providers.config/`. The manager updates an existing,
parseable row only, preserves every unknown object and unrelated package, and
requires a successful read-back. A configuration change can later be replaced
by a TCL cloud refresh; the optional 15-second monitor repairs it.

Static inspection of R75 V189 found a distinct hybrid. Its system-server
background blacklist is live, but a vendor coding error prevents
`backgroundProcessIgnoreList` from loading. Its framework has neither
`APP_AUTO_START` nor `APP_ASSOC_START`; its old Safety Guard instead toggles
`BOOT_COMPLETED` receiver components. Version 0.3.4 therefore verifies
blacklist absence and receiver state on that signature and treats association
as unavailable.

Static inspection of the sampled 2.10 firmware found two relevant system
components: a privileged `tguard` Binder used for one-shot memory reclamation,
and the power manager's `StandbyProcess` blacklist. The Binder requires
privileged kill permission and exposes no persistent whitelist, so the manager
does not call it. Static inspection of the sampled 3.00/R75 firmware found
`TclBackgroundProcessManagerImpl` in `system_server`; it consumes the
`BackgroundProcess` ignore, blacklist, and timed-kill lists covered above.
The exact T800T02/0013T02 V157 OTA was also inspected and contains the current
manager's `TGuardMemoryManager`, `BackgroundProcess`, `StandbyProcess`, and
blacklist-form `AppBootPolicy` schemas behind a direct-boot modern provider.
The inspected samples, component names, and safety rationale are recorded in
[the architecture research notes](docs/architecture-research.md).

## Compatibility and limitations

TCL Guard is a privileged, private-persistent system app and can register its
own priority-1000 boot receivers. Android gives a normal sideloaded app no
supported way to guarantee that it runs before TCL Guard. TCL Guard Manager
therefore combines the defenses available on the detected firmware:

1. apply TCL's persistent startup app-ops where available, or re-enable the
   app's boot receivers on the early R75 implementation;
2. persist the TGuard 1.x kill whitelist before reboot where that module exists;
3. add Guard Manager to TCL's foreground/start policy where supported;
4. request the earliest public direct-boot delivery;
5. keep the manager itself in every detected writable OEM process policy; and
6. repair those policies when a service restarts or cloud configuration
   replaces them.

The app fails safely when a detected policy row cannot be parsed. It does not
replace unknown OEM entries. When no persistent process-protection API exists,
that table cell is neutral while the supported app-op, battery, and VPN subset
remains usable.

An emulator can validate the interface, boot receiver, foreground service,
local ADB authorization, and standard Android secure settings. Only a compatible
physical TCL television can validate the vendor Guard service and TCL-specific
app-ops.

## Privacy and permissions

TCL Guard Manager contains no analytics or advertising components. Its network
client is restricted to the loopback ADB address. Android permissions are used
as follows:

- `INTERNET` opens the local ADB socket.
- `QUERY_ALL_PACKAGES` populates the user-facing installed-app picker.
- `RECEIVE_BOOT_COMPLETED` supports the optional boot modes.
- Foreground-service and notification permissions support optional continuous
  monitoring.

App backups are disabled so that the generated ADB identity is not exported
through Android backup.

## Build

The project requires JDK 17 and Android SDK 37. On Windows:

```powershell
.\gradlew.bat :app:lintDebug :app:testDebugUnitTest :app:assembleDebug `
  :guard-fixture:lintDebug :guard-fixture:assembleDebug --console=plain
```

The debug APK is written to:

```text
app\build\outputs\apk\debug\app-debug.apk
```

To produce the unsigned release artifact:

```powershell
.\gradlew.bat :app:assembleRelease
```

Sign `app\build\outputs\apk\release\app-release-unsigned.apk` before installing
it.

## Emulator Guard fixture

The `guard-fixture` module is a test-only Android TV app that implements the
small part of TCL Guard's dump contract used by the manager. Its application ID
and service component are:

```text
com.tcl.guard/.memorymanager.TGuardService
```

It starts with an OEM-like whitelist and resets that whitelist at direct boot,
allowing a stock Android TV emulator to exercise the manager's real loopback
ADB repair path.

> [!CAUTION]
> Never install the fixture on a real TCL television. Its package name
> intentionally collides with the genuine Security Guard package.

After installing and launching both debug APKs, authorize and apply TCL Guard
Manager once, then run:

```powershell
.\scripts\run-guard-fixture-qa.ps1 -UseReverseTunnel
```

Add `-Reboot` to exercise direct boot. The script refuses to reset
`com.tcl.guard` unless the installed package identifies itself as the debuggable
fixture, preventing it from running that command against genuine TCL Guard.

A stock Android image cannot implement TCL's private services, provider rows,
or app-ops. Those command paths have unit-test coverage but still require
compatible TCL hardware for end-to-end validation. Version 0.3.6 is
experimental until each architecture is exercised on representative TVs.

## Project layout

```text
app/            Production TCL Guard Manager application
guard-fixture/  Emulator-only fake Guard service
scripts/        Guard reset/restoration QA automation
```

The original TCL integration was developed in the v2rayNG `google-tv-ui`
workspace and generalized here as a standalone application.

## License

TCL Guard Manager is distributed under the [GNU General Public License
v3.0](LICENSE).
