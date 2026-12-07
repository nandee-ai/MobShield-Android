# Changelog

## 1.1.0

### Upgrade notes

- **Signer digests.** `expectedSigners` is compared to the SHA-256 digest of the signing certificate,
  as printed by `apksigner verify --print-certs` and shown in Play Console. A digest captured at
  runtime from 1.0.10 or earlier must be replaced with that value.
- **Reports with a challenge need a completed scan.** `currentReport(challenge)` throws
  `IllegalStateException`, and `currentAttestedReport` throws `ReportAttestationException`, when
  MobShield is not running or no scan finishes within `MobShield.FIRST_SCAN_WAIT_MS`.
- **Scoring changed.** Correlated signals are combined instead of added, so totals for the same
  signals can be lower than in 1.0.10. See [docs/scoring.md](docs/scoring.md).
- `android.hook.frida_port` now defaults to 30 / 50 (LOW). `android.debug.ptrace` is no longer
  emitted; an attached tracer is reported by `android.debug.tracerpid`.
- `mobshield-detect-root` adds seven `<queries>` package entries to the merged manifest, which
  Android 11+ requires for its installed-package check.
- JitPack coordinates are now `com.github.nandee-ai:MobShield-Android`. The Maven Central group is
  unchanged (`io.github.inforaam`).

### Added

- **Attested reports.** Reports can carry a server-issued challenge and be signed with a
  hardware-backed key (Key Attestation) or bound to a Play Integrity token. Report schema is
  `report-2`. See [docs/report-attestation.md](docs/report-attestation.md).
- **Correlated-signal scoring** with `MobShieldConfig.signalGroups`, and `signalSetVersion`
  (`signals-2026.11.0`) in every report.
- **Termination controls.** Termination needs a signal that is strong on its own, and `terminateOn`
  limits which threat types can end the process. See [docs/termination.md](docs/termination.md).
- **Integrity.** Signer certificates are read from the APK Signature Scheme v2/v3/v3.1 block.
  New signals `android.integrity.package_id`, `android.integrity.apk_path`,
  `android.integrity.check_unavailable` and `android.integrity.module_unavailable`; an install
  initiator check on API 30+; `expectedNativeLibSha256ByAbi`; and `IntegrityAnchors` for reading the
  values to configure. See [docs/detection/android-integrity.md](docs/detection/android-integrity.md).
- Each detector module ships its own registrar, so the Maven Central modules work without the
  umbrella artifact.
- A warning is logged for signal names, `detectionTuning` entries and `signalGroups` entries that
  match no threat type.

### Changed

- `detectionTuning` applies to every signal.
- The personalization header holds a public build ID and no key material.
- `MobShieldReporter.sign` and HMAC-signed reports are deprecated in favour of attested reports.
- A detection module that fails, a signing block that cannot be read, and a native library with no
  configured digest for the loaded ABI are reported as unavailable instead of passing.
- `common.hook.prologue` uses the entry heuristic only and skips code that is not mapped readable.
- The Frida thread-name list no longer includes generic worker names.
- The Gradle plugin validates the signer digest, package name and version.

### Fixed

- `android.hook.frida_port` waits for the non-blocking connect to complete.
- The whole-APK checksum request passes the trust setting the platform requires.
- The debugger timing check uses fixed-width arithmetic and the fastest of several runs.
- Native library checksums work when libraries are not extracted from the APK.
