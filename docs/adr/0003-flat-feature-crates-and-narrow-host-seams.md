# Flat Tier-2 Feature Crates with Narrow Dynamic Host Seams

To preserve fast incremental compilation and strict locality across feature crates (`features/*`), Tier-2 crates must have zero horizontal Cargo dependencies, own their own UI state slices privately, and interact with host capabilities exclusively through narrow `&mut dyn *Host` trait objects defined in `app-kernel`. Cross-feature coordination flows through an `AppCommand` / `AppEvent` queue routed by `apps/desktop` during the `React` phase rather than direct state mutation or a monolithic `AppState` inside `app-kernel`.

## Considered Options

- **Generic Host traits (`fn render<H: Host>(...)`)**: Avoids dynamic dispatch overhead, but duplicates monomorphization across every feature crate and significantly slows incremental builds.
- **Centralized `AppState` in `app-kernel`**: Simplifies cross-feature reads, but turns `app-kernel` into a god crate where any feature UI change triggers workspace-wide rebuilds.

## Consequences

- `app-kernel` stays small and stable, containing only shared domain IDs, read-only summary projections, narrow `*Host` traits, keybind definitions, and `AppCommand`/`AppEvent` types.
- Pure `Derive` and `React` logic in each feature is unit-testable through fake `*Host` adapters without booting the Rune GUI or Tokio runtime.
