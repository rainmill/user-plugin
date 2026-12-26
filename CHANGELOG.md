# Changelog

Notable changes to `rainmill-user`. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/) as Cargo reads it: before 1.0 a minor
bump is breaking and a patch is additive.

## [Unreleased]

### Breaking

- Requires Laterite 0.13: the plugin declares itself in `plugin.yaml`, lists its versions in `updates/version.yaml`, and keeps its descriptors in `descriptors/`.

### Changed

- Requires Laterite 0.10.
- The settings item is labelled User Settings.

### Added

- Users are principals of the kind `user`: `principal::UserStore`, registered with
  the module, so guards, tokens and a sign-in surface know them. Requires Laterite 0.13.2.


## [0.1.0] - 2026-11-10

### Added

- First release. Front-end users for Laterite: registration, activation, sign-in, password reset, bans, groups, guests and preferences, every change announced as an event.
