/// Applies the embedded capability registry and schema migrations to a store.
///
/// The root composition layer owns the embedded deployment registry; the
/// persistence crate owns migration execution and receives both inputs
/// explicitly.
pub async fn migrate_embedded_registry(store: &control_persistence::Store) -> anyhow::Result<()> {
    control_persistence::migrate_embedded_registry(store)
        .await
        .map_err(anyhow::Error::new)
}
