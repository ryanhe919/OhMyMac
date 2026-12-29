# OhMyMac

## Agent skills

### Issue tracker

Issues and specs live as GitHub issues in `ryanhe919/OhMyMac` (via `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Default 5-role triage vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.

## Coding & architecture standards

Read `docs/code-standards.md` before modifying any Swift, Rust, Python, Shell, or extension code (covers Chinese doc comments, file/function size & nesting limits, strict lints, dependency boundaries, data-flow predicate discipline, and cross-module state sync). Read `docs/architecture.md` when touching Swift ↔ Rust (UniFFI) boundaries or crate/package layering.

### Data-flow-first logic (mandatory before adding conditionals or mutations)

- **Trace the full data flow before writing any conditional or guard**: inspect the complete chain (`omm-domain` → domain crate → `omm-engine` → `omm-ffi` → `OhMyMacCore` → `Feature*Store` → SwiftUI View / `AIReviewSupport`) and reuse the canonical single source of truth instead of duplicating predicates, path normalization, or validators across layers. See `docs/code-standards.md` §5.
- **Keep SwiftUI `body` pure**: compute eligibility and safety-filtered collections once in the data/store layer; keep synchronous FFI and filesystem checks off view rendering paths.
- **Close the cross-module freshness loop on every mutation**: audit every affected consumer (`WorkspaceMutationBus`, Rust `reconcile_removed_paths`, SQLite snapshots, `SmartCare`, `MyActivity`, `MenuBar`, `BackgroundDaemonCoordinator`, `RealtimeProtectionCoordinator`, `AIReviewCoordinator`). Persist `recordActivity` before reconciling, await Rust reconciliation before publishing bus events, and broadcast only targets that actually succeeded or were already gone. See `docs/code-standards.md` §6.
- **Run quality gates before finishing**: verify changes with `just lint` (and relevant unit/integration tests).
