# TCL Android / Google TV firmware and Guard compatibility matrix

Research date: **2026-07-29**

Manager baseline: **TCL Guard Manager 0.3.5** (updated behavior, original firmware research dates)

## Scope and important limitations

This document maps publicly identified TCL Android TV and Google TV firmware
families to the protection mechanisms currently implemented by TCL Guard
Manager. It is a compatibility guide, **not a firmware flashing guide**.

TCL does not publish a complete worldwide table of the latest firmware for
every model, size, region, and project ID. Its official instructions tell the
TV to check for an update and note that releases can be gradual and
model/software-specific; USB packages are supplied only in some support cases.
See TCL's official instructions for
[Google TV](https://support.tcl.com/en_US/perform-software-update-gtvs) and
[Android TV](https://support.tcl.com/en_US/how-to-update-the-software-on-an-android-tv).

Consequently, **last public firmware** below means the newest production
package found in public firmware indexes as of the research date. It is not a
promise that TCL offers that package over the air in every country, nor that it
is valid for every TV carrying the same marketing name.

The software platform prefix is more reliable than the model name:

```text
V8-T653T01-LF1V655
   └──────┘
   platform / firmware family
```

TCL has shipped the same marketing model with different mainboards. C655,
P755, C845, S5400, and S6500 are prominent examples. Never infer firmware
interchangeability from the model name alone. Confirm the complete prefix
shown under **Settings > System > About > Product information**. A wrong
platform or project-ID package can brick the TV. The community-maintained
[platform map](https://faserf.github.io/TCL-Discussion-Telegram/chipsets/)
documents this regional and production-run reuse.

## Compatibility grades

| Grade | Meaning |
|---|---|
| **A — confirmed** | Tested on real hardware, including cold boot and persistent protection. |
| **B — strong** | The named firmware package was extracted and its relevant APKs, providers, and system services were inspected locally. |
| **C — probable** | A close firmware from the same platform was inspected, or the expected Guard version is reported on hardware, but the listed latest package was not fully inspected. |
| **D — experimental** | Safety Guard is known to exist, but its package ID or writable policy schema has not been tied to an inspected firmware. |
| **E — limited/unknown** | Only generic Android features, or at most a legacy start permission, should be expected. |

Grades describe confidence in **TCL-specific protection**, not whether the TV
can run the app. Always-on VPN selection, lockdown, battery exemption, and the
status report are generic Android/ADB functions and should remain available
when loopback ADB works.

## Implemented protection backends

The implementation is capability-driven: it probes the TV for working
services and provider rows instead of enabling behavior from a version number
alone. Detailed reverse-engineering evidence is in
[architecture-research.md](architecture-research.md).

| Backend detected by the manager | OEM protection that can be applied |
|---|---|
| **TGuard 1.x legacy service + `TGuardMemoryManager`** | Read/merge/write persistent kill whitelist, update the live service whitelist, TCL auto-start and association app-ops, and `AppBootPolicy`. This is the most complete path. |
| **Early R75 / TGuard 1.x hybrid** | Remove apps from the active `BackgroundProcess` and `StandbyProcess` blacklists. The positive background ignore list is written only as defense-in-depth because V189's loader is broken. Enable and verify each app's `BOOT_COMPLETED` receivers; association is unavailable. Dormant TGuard/AppBoot rows are not counted as protection. |
| **TGuard 3.x / `BackgroundProcess`** | Add apps to `backgroundProcessIgnoreList`, remove them from process kill/blacklists, apply TCL app-ops, and update `AppBootPolicy`. Functionally a complete modern path. |
| **TGuard 2.x / `StandbyProcess`** | Remove apps from standby process and wakelock blacklists and apply the available start policies. There is no general positive kill whitelist in the inspected architecture. |
| **Legacy `com.tcl.tvweishi`** | Numeric app-op 28 for auto-launch only. No safe writable kill whitelist or association policy was found. |
| **`com.tcl.appstatecontroller`** | Re-enable disabled packages and verify their state. The private enable list cannot be verified. |
| **Unknown or no TCL backend** | Generic always-on VPN, lockdown, battery exemption, boot receiver/service, and status reporting only. |

## Model and firmware matrix

Model lists are grouped by firmware platform and are deliberately marked as
non-exhaustive. Parenthesized or qualified models are especially likely to
have another platform in a different size or market.

| Platform / aliases | Known model families (non-exhaustive) | Public firmware inspected / last found | Guard / memory-management evidence | Best-guess TCL Guard Manager status |
|---|---|---|---|---|
| **T655T01 / 0015T01** | 2026 QM8L, X11L, C8L, RM9L; some QM7L listings must be checked by prefix | [`V8-0015T01-LF1V088`](https://t.me/s/saibaplustcl?before=311), built 2026-05-28, Android 14, 2026-03 patch | New Pentonic 800 branch. Neither the Guard package nor its system policy has been identified from an extracted T655 firmware in this project. | **D — experimental.** Generic VPN/battery features should work. TCL app-ops may work; kill protection must be considered unknown until a provider module is detected on hardware. |
| **T653T01 / 0012T01** | RM7L, C7L, C6L, X11K, C9K, C8K, C7K, C6K, P8K, T8C, 98C655, 85C655 Pro, 98P745/P755, C745x2, C755, C765, C805, C845x2, C855, C955, X955; QM7/QM8 and QM6L/QM7L regional relatives | [`V8-0012T01-LF1V655`](https://t.me/s/saibaplustcl?before=311), built 2026-06-25, Android 14, 2026-06 patch | V643 was extracted locally. It contains TGuard [`2.10.00_c3e2894_260116`](https://forum.softpedia.com/topic/1233258-televizoare-tcl-8xx-9xx-update-reglaje-probleme-etc/page__st__2988); the same build is independently reported in V637. Memory control lives in the system-server `StandbyProcess` policy, not the APK. No positive general kill whitelist was found. | **B for V643 / C for V655 — strong partial.** Standby and wakelock blacklist removal, TCL start app-ops, boot policy, and generic VPN protections are implemented. A positive kill-whitelist check may remain unavailable. |
| **T800T02 / 0013T02** | P6L, P7L, T6D, V6C, T6C, C6KS, P7K, P755, C655, C655 Pro, T7B and regional P7xB/C6xB variants | [`V8-0013T02-LF1V157`](https://t.me/s/saibaplustcl?before=295), built 2026-03-18, Android 12, 2025-12 patch ([public package mirror](https://www.mediafire.com/file/upap1476p8y7y9i/V8-T800T02-LF1V157.zip/file)) | The exact V157 OTA was extracted locally. It contains TGuard `3.00.00_4973589_260116`, a direct-boot `com.tcl.providers.config` 4.0.0 provider, and confirmed system-server consumers for `BackgroundProcess`, `StandbyProcess`, and `AppBootPolicy`. Its factory config also contains `TGuardMemoryManager/KillWhiteList`, although no V157 runtime consumer of that legacy row was found. | **B — strong/full static match.** The manager supports all four rows, named auto/association app-ops, boot/foreground policy, and generic VPN protections. Effective kill protection is grounded in the confirmed background/standby hooks; the extra persistent `KillWhiteList` write is defense-in-depth. The old live `memorymanager.TGuardService` is absent. |
| **R75PT01 early / V189** | P755, C655/C655 Pro, T7B and V6B variants identified with the R75 prefix | [`V8-R75PT01-LF1V189`](https://disk.yandex.ru/d/z4rOuAIkghVjzg), built 2024-06-12, Android 12, 2024-02 patch | The exact V189 recovery image was extracted locally. It has TGuard `1.01.09`, ConfigProvider 3.0.0, and a live system-server `BackgroundProcess` blacklist. Its positive ignore-list loader contains a confirmed DEX bug; the framework has no named TCL start app-ops, the packaged `AppBootPolicy` has no consumer, and old Safety Guard controls auto-launch by toggling boot receiver components. | **B — strong partial, implemented in 0.3.4.** Blacklist removal and component-level boot repair are supported and read back. Association is unavailable. The manager deliberately does not count the broken ignore list or dormant TGuard/AppBoot rows as effective protection. Real-TV retesting remains required. |
| **R75PT01 / 0008T01** | P8L/P8LS, P7L, P6K, P7K, V6C/V6D, T6C/T6D, C6KS/C6CS, P755, C655/C655 Pro, T7B, U64/U74/U65/U75, QLED780/810; some S551G/Q651G and QM5-family regional projects | [`V8-R75PT01-LF1V618`](https://t.me/s/saibaplustcl?before=311), built 2026-06-05, Android 14, 2026-03 patch | The exact V618 OTA was extracted locally. It contains TGuard `3.00.00_53c7d82_260311`; the durable controller is system-server `TclBackgroundProcessManagerImpl`, backed by the `BackgroundProcess` provider row. | **B — strong/full.** Positive background-process ignore entry, kill/blacklist removal, modern boot policy, TCL start app-ops, and generic protections are implemented. This is the strongest modern match, pending real-TV validation. |
| **T615T03 / MT9615** | C745x1, C845x1, C955 Japan, C735, C835, C935, C728, C825/R646-family variants | [`V8-T615T03-LF1V620`](https://t.me/tclupdates/271), built 2025-06-13; later `V999` files are test builds and are excluded | Hardware reports from V618 show TGuard `1.01.10`, and Safety Guard exposes legacy launch management. The exact V620 provider/service pair has not been extracted here. | **C — probable full legacy path.** The TGuard 1.x live service and persistent provider are plausible, but must be confirmed by the app's detected architecture and whitelist result. Generic protections and TCL app-ops should still work if the provider differs. |
| **R51MT02** (Android TV) | C645K and some P725/C725/P728/P737/P745/P815/C635/C645/P638 regional ATV projects | [`V8-R51MT02-LF1V923`](https://forums.whirlpool.net.au/archive/3l10m1rw-4) for the UK branch; V903 has the same date/revision in other markets (November 2024) | Exact V315 from the user's `BeyondTV6/BeyondTV4` TV was extracted. It has TGuard `1.01.00`, exported direct-boot `TGuardService`, persistent `TGuardMemoryManager`, legacy ConfigProvider, and `AppBootPolicy`. V315 also passed real cold-boot testing. | **A on V315; C on later R51MT02 — confirmed/probable full.** This is the reference architecture for the complete legacy implementation. Later branch packages are expected, but not proven, to preserve it. |
| **R51MT05** (Google TV) | P725/C725, P635/P638, P735, C635, C645, P745, P755 and C655 in selected sizes/markets; [Q650G](https://aws-obg-image-lb-4.tcl.com/content/dam/brandsite/region/china/privacy-portal/certihcations/Intertek-Cyber-Assured-Certification.pdf) is an independently certified R51MT05 model | [`V8-R51MT05-LF1V652`](https://t.me/s/saibaplustcl?before=311), built 2026-01-19, Android 11, 2024-12 patch. Higher-numbered V707 is an older-dated package still used by some R51 projects. | Same Realtek R51M hardware lineage as R51MT02; Safety Guard/TGuard and launch controls are widely reported. The latest GTV package has not been extracted for this project. | **C — probable full legacy path.** High likelihood of TGuard 1.x support, but the status screen must confirm the persistent whitelist and live service before calling the TV fully protected. |
| **R51AT01** | P635/P637, P655, S615/S61, V6B (many non-85-inch variants), A18, A28, U62, U64 | [`V8-R51AT01-LF1V138`](https://t.me/s/saibaplustcl?before=311), built 2026-03-12, Android 11, 2025-12 patch | Safety Guard and both launch-permission categories are reported on hardware. No R51AT firmware has been extracted to identify its kill-policy storage. | **D — experimental partial.** Auto-start/association are likely; persistent kill protection is unknown and must not be inferred merely because the Guard UI exists. |
| **R851T02** global | P8M, P615, P715, C715, SK8300 and related RT2851 Android TV projects | [`V8-R851T02-LF1V728`](https://www.mundotecnico.info/viewtopic.php?t=23995), Android 11; V660 is the last commonly indexed Android 9 branch | This predates the inspected TGuard architectures. It is a likely home for legacy Safety Guard (`com.tcl.tvweishi`), but the package-to-firmware association is not proven. | **E — likely limited.** If `tvweishi` is detected, the manager can request numeric auto-launch op 28. No kill whitelist or association control should be expected. |
| **R851T02 / R851T10** North America | 43/50/55/65/75S434 (`R851T02`); 32/40S330 (`R851T10`) | TCL publicly names [`V440` for S434 and `V091` for S330](https://support.tcl.com/en_US/vulnerabilities-found-in-tcl-android-tvs). These are the last versions found in an official public model table, but that 2020 security notice is **not** a current worldwide latest-firmware catalog. | North American firmware can omit or alter the global Safety Guard components. No matching package has been inspected. | **E — unknown TCL-specific support.** Treat as generic Android functionality unless the manager positively detects `tvweishi`, TGuard, or a supported provider row. |
| **T221T01** | Later-board A3+/A5+/A7, S5400, S60A, S6200, S65+, S66E variants | [`V8-T221T01-LF1V612`](https://foros.3dgames.com.ar/threads/1027263-tcl-32-40-serie-6500/page62), built 2023-12-12, Android 11, 2023-07 patch | Safety Guard is present, but no package or writable kill-policy API has been established. These models also demonstrate why S6500/S5400 names cannot identify a board. | **D/E — experimental to limited.** Generic features should work; legacy auto-launch may work if `tvweishi` is detected. Kill and association protection are unverified. |
| **T221T05** | S5400A, S5400AF, S53/S52 and some V5C sizes/regions | [`V8-T221T05-LF1V361`](https://4pda.to/forum/index.php?showtopic=1076334&st=3480), released 2026-04-20; staged V337 → V348 → V361 updates are reported | Safety Guard is present and performs cleaning/app installation, but no usable kill whitelist has been identified. | **D/E — experimental to limited.** Expect generic protections; only detected legacy start permission should be trusted. |
| **T221T09 / 0003T09** | S51K and some 2025 V5C projects | [`V8-T221T09-LF1V080`](https://www.reddit.com/r/tcltvs/comments/1ss7qla/update_package_validation_error_43s51k_error_de/), dated 2026-02-28 | Only model/firmware reports were found. Guard package and memory-management architecture are unknown. | **E — unknown.** Generic Android protections only until a real device reports a supported capability. |
| **R41KT01** | Early-board S6500/S6400/S60A/S525, ES560/ES56x and related regional models | [`V8-R41KT01-LF1V383`](https://t.me/s/R41KT01?before=65), Android 9; package metadata dates the build to 2021-01-25 | Old Safety Guard is present and is associated with aggressive app cleanup, but its package/API was not tied to the inspected `tvweishi` sample. | **E — likely limited.** Generic VPN/battery features should work on Android 9. Treat OEM boot and kill protection as unavailable unless runtime detection proves otherwise. |

## Model-name ambiguity index

These are the most important collisions when interpreting the table:

| Marketing family | Known platform possibilities |
|---|---|
| **C655 / C655 Pro** | R51MT05, R75PT01/0008T01, T800T02/0013T02, and T653T01/0012T01 for selected large or Pro variants |
| **P755** | R51MT05, R75PT01, T800T02, and T653T01 for selected 98-inch/regional projects |
| **C745 / C845** | T615T03 on the original/x1 board; T653T01 on the later x2 board |
| **C725 / P725** | R51M hardware with R51MT02 Android TV or R51MT05 Google TV firmware variants, depending on market |
| **V6B / V6C** | R51AT01, R75PT01, or T800T02 depending on size and market |
| **S5400 / S5400A** | T221T01, T221T02, or T221T05 depending on suffix, factory, and market |
| **S6500** | R41KT01 on early boards; T221T01 on later boards |
| **QM8L / QM7L / QM6L** | T655/Pentonic 800 or T653/Pentonic 700 depending on model and regional project |

The official TCL compliance document for the C805 illustrates the safer
identification method: it ties the model to board/SoC and firmware together
(`MT9653`, `V8-T653T01...`) rather than relying only on “C805”.
[TCL/TÜV compliance document](https://www.tcl.com/content/dam/brandsite/global/privacy-portal/etsi.pdf)

## Practical interpretation

1. **R51MT02 V315 is the only Grade-A reference.** It proves the complete
   persistent-whitelist design on the user's television.
2. **R75 V618 and T800 V157 are the best-supported modern targets.** Their
   exact public OTAs and system-server policy consumers were inspected. T800
   exposes the richest provider set; it still needs real-TV cold-boot testing.
3. **R75 V189 is a separate early hybrid, not a reduced V618.** Version 0.3.4
   uses its working blacklist-removal and boot-component controls and leaves
   nonexistent association permission neutral.
4. **T653 is intentionally classified as partial.** The manager can remove
   apps from standby blacklists, but the inspected system has no positive
   general kill whitelist comparable to R51 or R75.
5. **A visible Safety Guard app is not proof of kill protection.** On several
   branches it is only a UI over start app-ops, while the actual memory policy
   moved into TCL system-server code.
6. **A green result is stronger than a model-table guess.** The manager probes
   both ConfigProvider authorities, validates the JSON schema, writes only a
   read/merge/update result, and verifies it. Unsupported cells should remain
   unavailable or grey rather than being reported as protected.

## What would upgrade a row's confidence

For a new TV/firmware combination, the most useful evidence is:

- the full software string and model/size/region;
- the Guard package name and version shown by TCL Guard Manager;
- the detected architecture label;
- a full manual verification report before and after **Apply now**;
- a cold-boot report showing whether the manager and protected VPN survive the
  first TCL memory sweep.

An extracted OTA containing `TGuard.apk`, TCL system-server components,
ConfigProvider, and the relevant `tclconfig` rows can raise an experimental row
to strong static compatibility even before hardware testing.

## Source quality

- **Primary/vendor evidence:** TCL update documentation, TCL's North American
  security bulletin, TCL compliance documents, and the actual OTA packages
  extracted under this repository's `.qa` workspace.
- **Secondary evidence:** public TCL firmware indexes, model-owner reports, and
  community platform maps. These are necessary because TCL does not expose a
  complete current firmware catalog. They establish what packages and hardware
  combinations are in the wild, but they do not make a package safe to flash.
- **Compatibility conclusions:** derived from the current code's endpoint
  probes and the static analysis documented in
  [architecture-research.md](architecture-research.md). They are estimates
  wherever the exact firmware has not been extracted or tested.
