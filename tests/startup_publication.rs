use control_persistence::Store;

async fn store() -> Store {
    let url = std::env::var("CONTROL_TEST_DATABASE_URL").expect("CONTROL_TEST_DATABASE_URL");
    let store = Store::connect(&url).await.expect("connect test PostgreSQL");
    control_persistence::migrate_embedded_registry(&store)
        .await
        .expect("migrate test PostgreSQL");
    store
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17 and the control_driver_ledger role"]
async fn startup_publication_ledgers_are_function_only() {
    let store = store().await;
    let mut publication = store.pool().begin().await.unwrap();
    sqlx::query("set local role control_driver_ledger")
        .execute(&mut *publication)
        .await
        .unwrap();
    let denied = sqlx::query("delete from control.workshop_route_startup_publications")
        .execute(&mut *publication)
        .await
        .unwrap_err();
    assert_eq!(
        denied
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("42501")
    );
    publication.rollback().await.unwrap();

    let mut runtime = store.pool().begin().await.unwrap();
    sqlx::query("set local role control_driver_ledger")
        .execute(&mut *runtime)
        .await
        .unwrap();
    let denied = sqlx::query("delete from control.workshop_route_startup_runtime_reservations")
        .execute(&mut *runtime)
        .await
        .unwrap_err();
    assert_eq!(
        denied
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("42501")
    );
    runtime.rollback().await.unwrap();
}
