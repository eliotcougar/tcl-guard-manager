# TCL Guard Manager

TCL Guard Manager is an unofficial Android TV companion for compatible TCL
televisions. It keeps user-selected apps out of TCL Security Guard's process
killer, applies relevant background-start permissions, and exposes Android's
hidden always-on VPN controls in a remote-friendly interface.

The app was created for software such as VPN clients that must remain available
in the background but may otherwise be unloaded when a TCL TV is low on memory.
It always protects itself and can protect any additional installed apps chosen
by the user.

> [!IMPORTANT]
> TCL Guard Manager relies on undocumented TCL interfaces that may differ
> between TV models and firmware releases. It is not affiliated with or
> supported by TCL. Read [Compatibility and limitations](#compatibility-and-limitations)
> before installing it.

## Features

- Adds the manager and selected apps to TCL Guard's in-memory `KillWhiteList`.
- Preserves every existing OEM whitelist entry and refuses to replace an empty
  or unparseable whitelist.
- Enables TCL's `APP_AUTO_START` and `APP_ASSOC_START` app-ops only where the
  selected app requests the corresponding behavior.
- Adds protected apps to Android's device-idle allowlist.
- Selects an installed `VpnService` as Android's always-on VPN, with optional
  lockdown mode.
- Offers independent **Start early at boot** and **Monitor TCL Guard every 15
  seconds** controls. Both are off by default.
- Shows the detected TV model, Android version, TCL Guard version, repair count,
  latest cycle time, and per-app protection state.
- Provides TV-oriented app and VPN pickers with icons, clear D-pad focus, and
  Left/Right shortcuts to **Cancel** and **Save**.

Application ID: `com.eliotcougar.tclcompanion`

## Requirements

- Android 7.0 or newer (API 24+).
- A compatible TCL Android TV or Google TV with Security Guard installed as
  `com.tcl.guard`.
- Developer options and USB debugging enabled on the TV.
- TCL firmware that exposes the local ADB endpoint on `127.0.0.1:5555` and the
  `com.tcl.guard/.memorymanager.TGuardService` dump contract used by the app.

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
  service stops after TCL Guard becomes available.
- **Monitor TCL Guard every 15 seconds** keeps a foreground service active and
  restores missing Guard whitelist entries. It can start at normal boot without
  enabling the early direct-boot option.

Neither background mode runs until the first successful **Apply now** cycle.
**Verify current status** is read-only.

## Status table

The compact status table reports the most recent full verification:

| Column | Meaning |
| --- | --- |
| Running | A process for the app was present in the latest Apply/Verify snapshot |
| Guard | Present in TCL Guard's kill whitelist |
| Boot | TCL auto-start app-op is allowed |
| Association | TCL association-start app-op is allowed |
| Battery | Present in Android's device-idle allowlist |
| VPN | Selected as Android's always-on VPN |

A green check means active, a red cross means missing, and a gray circle means
the protection does not apply to that app. The 15-second monitor updates its
cycle timestamp and Guard repair result, but it intentionally does not refresh
the **Running** process snapshot.

## How it works

TCL Guard Manager acts as a constrained ADB client inside the TV:

1. It connects only to ADB at `127.0.0.1:5555`.
2. It reads the current Guard service dump and parses every `KillWhiteList`
   entry.
3. It merges the requested package names into that set and writes the complete
   additive result through TCL Guard's undocumented `mKillWhiteList` argument.
4. It verifies the Guard result, applicable TCL app-ops, Android device-idle
   exemption, and always-on VPN secure settings.

Package names are validated, and the user interface exposes no free-form shell
input.

The immutable **OEM protected** rows are inferred from the first successfully
parsed Guard whitelist before mutation. TCL exposes no provenance flag, so the
manager records pre-existing packages after subtracting its own package and
every package it has ever managed. Newly observed Guard entries are added to
this persisted OEM baseline. Deselected user packages remain in managed history
and therefore cannot later be mistaken for OEM entries.

The direct-boot receiver requests priority `1000` and starts a `specialUse`
foreground service. Configuration and the generated ADB key are stored in
device-protected app storage. One authenticated loopback connection is reused
across monitoring cycles. If Android revokes the key, background work pauses
after the first authorization failure instead of repeatedly opening RSA dialogs;
selecting **Apply now** resumes it.

## Compatibility and limitations

TCL Guard is a privileged, private-persistent system app and can register its
own priority-1000 boot receivers. Android gives a normal sideloaded app no
supported way to guarantee that it runs before TCL Guard. TCL Guard Manager
therefore combines four defenses:

1. apply TCL's persistent startup app-ops before reboot;
2. request the earliest public direct-boot delivery;
3. keep the manager itself in Guard's additive whitelist; and
4. repair Guard's process-local whitelist when Guard restarts or reloads its
   configuration.

The app fails safely when the Guard service is unavailable or its whitelist
cannot be parsed. It does not attempt to fabricate or replace unknown OEM
entries.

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

A stock Android image cannot implement TCL's private `APP_AUTO_START` and
`APP_ASSOC_START` app-ops. Those command paths have unit-test coverage but still
require compatible TCL hardware for end-to-end validation.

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
