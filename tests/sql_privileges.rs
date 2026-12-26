//! Every SQL statement in the services must be allowed for the role that runs it.
//!
//! The other database tests connect as the schema owner, so a missing grant
//! passes them and only fails on a server. This test reads each statement out
//! of the source and has PostgreSQL plan it as the service's own role: planning
//! checks the privileges, needs no data and changes nothing.

use std::path::{Path, PathBuf};

use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, Connection as _};
use uuid::Uuid;

const APP: &str = "control_app";
const TENANT: &str = "control_tenant_api";
const DRIVER: &str = "control_driver";

/// Functions that several services call on whatever connection they hold.
const SHARED: &[(&str, &str)] = &[("lib.rs", "enqueue")];

/// Functions that only the migration runs, as the schema owner.
const OWNER: &[(&str, &str)] = &[("lib.rs", "sync_capability_registry")];

struct Statement {
    file: PathBuf,
    line: usize,
    function: String,
    /// The function's source up to the statement.
    context: String,
    sql: String,
}

/// Which roles must be allowed to run a statement.
enum Runs {
    Every(&'static [&'static str]),
    /// A helper on a borrowed connection: the source does not say whose.
    Either(&'static [&'static str]),
    Owner,
}

fn runs(statement: &Statement) -> Runs {
    let file = statement.file.file_name().unwrap().to_str().unwrap();
    let place = (file, statement.function.as_str());
    if OWNER.contains(&place) {
        return Runs::Owner;
    }
    if SHARED.contains(&place) {
        return Runs::Every(&[APP, TENANT]);
    }
    if file.starts_with("driver_") || statement.file.starts_with("crates/control-driver") {
        return Runs::Every(&[DRIVER]);
    }
    // Only the API connects as the tenant role; the worker is `control_app`.
    if !file.starts_with("api_") && !statement.file.starts_with("crates/control-api") {
        return Runs::Every(&[APP]);
    }
    let last = |needles: &[&str]| {
        needles
            .iter()
            .filter_map(|needle| statement.context.rfind(needle))
            .max()
    };
    let tenant = last(&[
        "tenant_store.begin",
        "begin_workshop(",
        "WorkshopTransaction",
    ]);
    let app = last(&["self.store", "begin_platform("]);
    match (tenant, app) {
        (Some(tenant), app) if app.is_none_or(|app| app < tenant) => Runs::Every(&[TENANT]),
        (_, Some(_)) => Runs::Every(&[APP]),
        _ => Runs::Either(&[APP, TENANT]),
    }
}

/// String literals of Rust source as `(byte offset, value)`.
fn literals(source: &str) -> Vec<(usize, String)> {
    let bytes = source.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let rest = &source[at..];
        if rest.starts_with("//") {
            at += rest.find('\n').unwrap_or(rest.len());
        } else if rest.starts_with("r\"") || rest.starts_with("r#") {
            let hashes = rest[1..].bytes().take_while(|byte| *byte == b'#').count();
            if bytes.get(at + 1 + hashes) != Some(&b'"') {
                at += 1;
                continue;
            }
            let body = &rest[hashes + 2..];
            let end = body
                .find(&format!("\"{}", "#".repeat(hashes)))
                .expect("raw string ends");
            found.push((at, body[..end].to_owned()));
            at += hashes + 2 + end + 1 + hashes;
        } else if rest.starts_with("'\"'") || rest.starts_with("'\\\"'") {
            at += rest[1..].find("'").unwrap() + 2;
        } else if bytes[at] == b'"' {
            let start = at;
            let mut value = Vec::new();
            at += 1;
            while bytes[at] != b'"' {
                if bytes[at] != b'\\' {
                    value.push(bytes[at]);
                    at += 1;
                } else if bytes[at + 1] == b'\n' {
                    at += 2;
                    while bytes[at].is_ascii_whitespace() {
                        at += 1;
                    }
                } else {
                    value.push(match bytes[at + 1] {
                        b'n' => b'\n',
                        b't' => b'\t',
                        other => other,
                    });
                    at += 2;
                }
            }
            at += 1;
            found.push((start, String::from_utf8(value).expect("UTF-8 literal")));
        } else {
            at += rest.chars().next().unwrap().len_utf8();
        }
    }
    found
}

fn is_statement(literal: &str) -> bool {
    let start = literal.trim_start().to_ascii_lowercase();
    ["select", "insert into", "update", "delete from", "with"]
        .iter()
        .any(|verb| {
            start
                .strip_prefix(verb)
                .is_some_and(|rest| rest.starts_with(char::is_whitespace))
        })
}

/// Blanks the test modules, which may stand anywhere in a file, and keeps the
/// line numbers of the code around them.
fn without_tests(source: &str) -> String {
    let mut code = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(start) = rest.find("\n#[cfg(test)]\nmod ") {
        let module = &rest[start + 1..];
        let first_line = module.find("\nmod ").expect("module") + 1;
        let declaration = module[first_line..].lines().next().unwrap_or_default();
        let end = if declaration.ends_with(';') {
            first_line + declaration.len()
        } else {
            module.find("\n}\n").expect("the test module ends") + 2
        };
        code.push_str(&rest[..=start]);
        code.extend(module[..end].matches('\n'));
        rest = &module[end..];
    }
    code.push_str(rest);
    code
}

fn statements(file: &Path, source: &str) -> Vec<Statement> {
    let source = &without_tests(source);
    let mut functions = Vec::new();
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        let declaration = line.trim_start();
        let name = declaration
            .split_once("fn ")
            .filter(|(before, _)| {
                before
                    .split_whitespace()
                    .all(|word| word.starts_with("pub") || word == "async" || word == "const")
            })
            .map(|(_, after)| after)
            .and_then(|after| after.split(['(', '<']).next());
        if let Some(name) = name {
            functions.push((offset, name.to_owned()));
        }
        offset += line.len();
    }
    literals(source)
        .into_iter()
        .filter(|(_, literal)| is_statement(literal))
        .map(|(at, sql)| {
            let (start, function) = functions
                .iter()
                .rev()
                .find(|(start, _)| *start < at)
                .cloned()
                .unwrap_or((at, String::new()));
            Statement {
                file: file.to_owned(),
                line: source[..at].matches('\n').count() + 1,
                function,
                context: source[start..at].to_owned(),
                sql: sql.trim().trim_end_matches(';').to_owned(),
            }
        })
        .collect()
}

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("read source directory") {
        let path = entry.expect("read source entry").path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// Plans a statement as `role`: `Ok(false)` when PostgreSQL cannot plan it
/// without its real parameters, `Err` with the reason when it is refused.
async fn plan(connection: &mut sqlx::PgConnection, role: &str, sql: &str) -> Result<bool, String> {
    let mut transaction = connection.begin().await.expect("begin");
    sqlx::raw_sql(AssertSqlSafe(format!("set local role {role}")))
        .execute(&mut *transaction)
        .await
        .expect("assume the service role");
    let planned = sqlx::raw_sql(AssertSqlSafe(format!("explain (generic_plan) {sql}")))
        .execute(&mut *transaction)
        .await;
    transaction.rollback().await.expect("roll back");
    let Err(error) = planned else {
        return Ok(true);
    };
    let database = error.as_database_error().expect("a PostgreSQL error");
    match database.code().as_deref() {
        // Parameter types the text alone does not settle.
        Some("42P18" | "42P08") => Ok(false),
        // Tables of a workshop's own Odoo or Paperless database.
        Some("42P01") if !sql.contains("control.") => Ok(false),
        _ => Err(format!("{role}: {}", database.message())),
    }
}

#[test]
fn statements_after_a_test_module_are_found() {
    let source = "fn first() {\n    q(\"select 1\");\n}\n\n#[cfg(test)]\nmod tests {\n    fn t() {\n        q(\"select 2\");\n    }\n}\n\nfn last() {\n    q(\"select 3\");\n}\n";
    let found = statements(Path::new("api_x.rs"), source)
        .into_iter()
        .map(|statement| (statement.function, statement.line, statement.sql))
        .collect::<Vec<_>>();
    assert_eq!(
        found,
        [
            ("first".to_owned(), 2, "select 1".to_owned()),
            ("last".to_owned(), 13, "select 3".to_owned()),
        ]
    );
}

#[tokio::test]
#[ignore = "requires a PostgreSQL 17 CONTROL_TEST_ADMIN_URL with CREATEDB"]
async fn every_statement_is_allowed_for_the_role_that_runs_it() {
    let admin_url = std::env::var("CONTROL_TEST_ADMIN_URL").expect("CONTROL_TEST_ADMIN_URL");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&admin_url)
        .await
        .expect("connect PostgreSQL administrator");
    for role in [APP, TENANT, DRIVER] {
        sqlx::raw_sql(AssertSqlSafe(format!(
            "do $$ begin
               if not exists(select 1 from pg_roles where rolname='{role}') then
                 create role {role};
               end if;
             end $$"
        )))
        .execute(&admin)
        .await
        .expect("create service role");
    }
    let database = format!("control_privileges_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(AssertSqlSafe(format!("create database \"{database}\"")))
        .execute(&admin)
        .await
        .expect("create disposable database");
    let mut url = url::Url::parse(&admin_url).expect("CONTROL_TEST_ADMIN_URL is a URL");
    url.set_path(&database);
    let store = control_persistence::Store::connect(url.as_str())
        .await
        .expect("connect disposable database");
    control_persistence::migrate_embedded_registry(&store)
        .await
        .expect("migrate disposable database");
    // The migration leaves row security off on its own connection.
    store.pool().close().await;
    let mut connection = sqlx::PgConnection::connect(url.as_str())
        .await
        .expect("connect to the migrated database");

    let mut files = Vec::new();
    for package in ["persistence", "api", "worker", "driver"] {
        sources(
            Path::new(&format!("crates/control-{package}/src")),
            &mut files,
        );
    }
    files.sort();
    let (mut planned, mut refused) = (0, Vec::new());
    for file in files {
        let source = std::fs::read_to_string(&file).expect("read source file");
        for statement in statements(&file, &source) {
            let (roles, any) = match runs(&statement) {
                Runs::Every(roles) => (roles, false),
                Runs::Either(roles) => (roles, true),
                Runs::Owner => continue,
            };
            let mut errors = Vec::new();
            for role in roles {
                match plan(&mut connection, role, &statement.sql).await {
                    Ok(checked) => planned += usize::from(checked),
                    Err(error) => errors.push(error),
                }
            }
            if !errors.is_empty() && !(any && errors.len() < roles.len()) {
                refused.push(format!(
                    "{}:{} {} as {}",
                    file.display(),
                    statement.line,
                    statement.function,
                    errors.join(", ")
                ));
            }
        }
    }
    connection.close().await.expect("close connection");
    sqlx::raw_sql(AssertSqlSafe(format!(
        "drop database \"{database}\" with (force)"
    )))
    .execute(&admin)
    .await
    .expect("drop disposable database");
    assert!(refused.is_empty(), "refused:\n{}", refused.join("\n"));
    // A scanner that stops finding statements must not pass quietly.
    assert!(planned > 400, "only {planned} statements were checked");
}
