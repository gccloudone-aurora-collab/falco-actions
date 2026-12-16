# Changelog

## [4.0.0](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v3.2.1...v4.0.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* **analyze:** Rename custom-rule-file to policy-file in Analyze steps. The old input is no longer recognized.

### Features

* **analyze:** replace custom-rule-file with policy-file and support HTTPS rules ([#91](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/91)) ([d96aca6](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/d96aca6936874bfbc894eb26dc5dc3cb88d5143b))

## [3.2.1](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v3.2.0...v3.2.1) (2026-12-16)


### Bug Fixes

* **analyze:** report container names, image tags and immutable digests ([#67](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/67)) ([8f174ad](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/8f174ad74d895a2da41f9f933a37541a233e18ac)), closes [#85](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/85)
* improve network and DNS evidence summaries ([#88](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/88)) ([c49a262](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/c49a262be78f9f5c159dae78bbf051394dc3b0f1))

## [3.2.0](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v3.1.1...v3.2.0) (2026-12-15)


### Features

* **analyze:** collapse job summary tables by default ([#69](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/69)) ([e83d134](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/e83d134693daf7658dc850fd99559f1d4d3ef1f2))


### Bug Fixes

* restore container names and image details and test the rendered summary ([#68](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/68)) ([1a5c2b5](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/1a5c2b5ef42d43f5c0d9f49316b84410dd49afe6))

## [3.1.1](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v3.1.0...v3.1.1) (2026-12-15)


### Bug Fixes

* **analyze:** distinguish processes and file access behind repeated detections ([#65](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/65)) ([5667fec](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/5667fec74d423f7a9ca2d136b2f3e6bff78c03d9))

## [3.1.0](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v3.0.0...v3.1.0) (2026-12-15)


### Features

* **protect:** load trusted HTTPS policies before checkout ([#63](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/63)) ([96bef11](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/96bef11857d4c26bc82c24b36f7cf75e0cc6138b))

## [3.0.0](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v2.0.0...v3.0.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* Remove live Falco and mode. Use start, stop and analyze in one job. Set detector inputs on analyze and capture inputs on start. Report selected metadata by default.

### Features

* collect evidence during capture and replay Falco offline for GBS v3 ([#60](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/60)) ([938302c](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/938302c355d16dfdbbeecb28c1a5a9cc9d1212ef))

## [2.0.0](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v1.4.0...v2.0.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* Upgrade start, stop and analyze together. Remove artifact prefixes and downstream capture replay. Use the same job for all three steps. Review historical v1 artifacts separately. Forced runner termination can prevent cleanup, so use disposable runners.

### Features

* keep SCAP on the originating runner and replay in the same job ([#57](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/57)) ([0e2d377](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/0e2d377ec67a8c232114f0f2df4204a7a2400e96))

## [1.4.0](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v1.3.0...v1.4.0) (2026-12-14)


### Features

* **analyze:** combine matrix captures in one analysis job ([#54](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/54)) ([0a5e302](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/0a5e3029197509154c63871feca04bd51db658ff))

## [1.3.0](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v1.2.1...v1.3.0) (2026-12-14)


### Features

* **analyze:** expose detection-count for downstream jobs ([#52](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/52)) ([e919768](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/e9197686173fd110ad3dac46f407a96c01c35f9a))
* **analyze:** expose replay detection count for downstream jobs ([e919768](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/e9197686173fd110ad3dac46f407a96c01c35f9a))

## [1.2.1](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v1.2.0...v1.2.1) (2026-12-14)


### Bug Fixes

* **analyze:** retain container IDs when image metadata is missing ([#51](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/51)) ([f9bb39d](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/f9bb39dad9f54132811df519dadbe33b0a20071c))
* centralize Python dependencies with uv ([#49](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/49)) ([ad450f3](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/ad450f3d042a2afccd403d2b8b29bb7686d9088e))

## [1.2.0](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v1.1.0...v1.2.0) (2026-12-14)


### Features

* **analyze:** add opt-in reputation checks for DNS domains ([#42](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/42)) ([de90f60](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/de90f60c6ab61cea365f668321651c7a2ee8c8d4))

## [1.1.0](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/compare/v1.0.0...v1.1.0) (2026-12-13)


### Features

* isolate capture artifacts and record PR tests with GBS v1.0.0 ([#39](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/39)) ([870246a](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/870246ad2408f2d0f5b2d09d36b61295a0905cc9))
* pin sensor image tags and digests with Renovate ([#41](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/41)) ([d4a71af](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/d4a71afe877b1644fc403442417eb7954aaf2782))

## 1.0.0 (2026-12-13)


### Features

* automate GBS releases with Release Please ([#37](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/issues/37)) ([2bc9553](https://github.com/gccloudone-aurora-collab/ghost-based-sensors/commit/2bc955338d8b6586dddfecdd15fe588fd5f04bc4))
