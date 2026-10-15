//! Fail-closed observation of a never-started initial-release candidate.
//! The caller must hold shared-host quiescence and prove the empty fleet in SQL.
use super::*;
use std::collections::BTreeSet;

pub(super) struct CandidateExpectation<'a> {
    pub name: &'a str,
    pub image_ref: &'a str,
    pub image_config: &'a str,
    pub config_digest: &'a str,
    pub extension_volume: &'a str,
    pub odoo_data_volume: &'a str,
    pub runtime_secret_source: &'a str,
    pub network: &'a str,
    pub role: &'a str,
    pub control_url: &'a str,
    pub configuration_name: &'a str,
    pub workspace: &'a str,
    pub postgres_host: &'a str,
    pub postgres_port: &'a str,
}

fn strings_equal(value: Option<&Value>, expected: &[String]) -> bool {
    let Some(actual) = value.and_then(Value::as_array) else {
        return false;
    };
    let Some(actual) = actual.iter().map(Value::as_str).collect::<Option<Vec<_>>>() else {
        return false;
    };
    let unique: BTreeSet<_> = actual.iter().copied().collect();
    actual.len() == unique.len() && unique == expected.iter().map(String::as_str).collect()
}

pub(super) fn inspect_created_candidate(
    inspect: &Value,
    expected: &CandidateExpectation<'_>,
) -> Result<String, DriverError> {
    let reject = || DriverError::internal("initial release candidate observation mismatch");
    let id = inspect
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(reject)?;
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(reject());
    }
    let env = vec![
        format!("HOST={}", expected.postgres_host),
        format!("PORT={}", expected.postgres_port),
        format!("USER={}", expected.role),
        format!("MB_CONTROL_API_URL={}", expected.control_url),
        "MB_ODOO_CLIENT_TOKEN_ROOT=/run/mb-odoo-client-secrets".into(),
        "MB_CONTROL_BRIDGE_TOKEN_FILE=/run/mb-release-secrets/bridge-token".into(),
        format!(
            "ODOO_RC=/run/mb-release-secrets/{}",
            expected.configuration_name
        ),
        "PYTHONPATH=/opt/mb-extension/python".into(),
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        "LANG=en_US.UTF-8".into(),
        "ODOO_VERSION=19.0".into(),
    ];
    let exact_strings = [
        ("/Name", format!("/{}", expected.name)),
        ("/Image", expected.image_config.into()),
        ("/Config/Image", expected.image_ref.into()),
        ("/Config/User", "odoo".into()),
        ("/Config/WorkingDir", "".into()),
        (
            "/Config/Labels/mb.config-digest",
            expected.config_digest.into(),
        ),
        ("/Config/Labels/mb.image-digest", expected.image_ref.into()),
        ("/Config/Labels/mb.kind", "odoo-release-runtime".into()),
        ("/Config/Labels/mb.workspace", expected.workspace.into()),
        ("/State/Status", "created".into()),
        ("/State/StartedAt", "0001-01-01T00:00:00Z".into()),
        ("/State/FinishedAt", "0001-01-01T00:00:00Z".into()),
        ("/HostConfig/NetworkMode", expected.network.into()),
        ("/HostConfig/RestartPolicy/Name", "no".into()),
        ("/HostConfig/PidMode", "".into()),
        ("/HostConfig/IpcMode", "private".into()),
        ("/HostConfig/UTSMode", "".into()),
        ("/HostConfig/UsernsMode", "".into()),
        ("/HostConfig/CgroupnsMode", "private".into()),
    ];
    if exact_strings
        .iter()
        .any(|(p, v)| inspect.pointer(p).and_then(Value::as_str) != Some(v))
        || [
            "/State/Running",
            "/State/Paused",
            "/State/Restarting",
            "/State/Dead",
            "/State/OOMKilled",
            "/HostConfig/Privileged",
            "/HostConfig/AutoRemove",
            "/HostConfig/PublishAllPorts",
            "/Config/OpenStdin",
            "/Config/Tty",
        ]
        .iter()
        .any(|p| inspect.pointer(p).and_then(Value::as_bool) != Some(false))
        || inspect.pointer("/State/Pid").and_then(Value::as_u64) != Some(0)
        || inspect
            .pointer("/HostConfig/ReadonlyRootfs")
            .and_then(Value::as_bool)
            != Some(true)
        || inspect.pointer("/Config/Entrypoint") != Some(&json!(["/entrypoint.sh"]))
        || inspect.pointer("/Config/Cmd")
            != Some(&json!([
                "odoo",
                "--no-database-list",
                "--addons-path=/opt/mb-extension/addons,/usr/lib/python3/dist-packages/odoo/addons",
                "--load=base,web,mb_dbfilter_gateway",
                "--proxy-mode"
            ]))
        || !strings_equal(inspect.pointer("/Config/Env"), &env)
        || !strings_equal(
            inspect.pointer("/HostConfig/Binds"),
            &[
                format!("{}:/var/lib/odoo", expected.odoo_data_volume),
                format!("{}:/opt/mb-extension:ro", expected.extension_volume),
            ],
        )
        || inspect.pointer("/HostConfig/CapDrop") != Some(&json!(["ALL"]))
        || inspect.pointer("/HostConfig/GroupAdd") != Some(&json!(["0"]))
        || inspect.pointer("/HostConfig/Tmpfs")
            != Some(
                &json!({"/tmp":"rw,noexec,nosuid,size=64m","/var/run/odoo":"rw,noexec,nosuid,size=16m"}),
            )
    {
        return Err(reject());
    }
    for key in [
        "CapAdd",
        "Devices",
        "DeviceRequests",
        "VolumesFrom",
        "Links",
        "ExtraHosts",
        "SecurityOpt",
    ] {
        if inspect
            .pointer(&format!("/HostConfig/{key}"))
            .is_some_and(|v| !v.is_null() && v != &json!([]))
        {
            return Err(reject());
        }
    }
    if inspect.pointer("/HostConfig/PortBindings") != Some(&json!({})) {
        return Err(reject());
    }
    let mounts = inspect
        .pointer("/HostConfig/Mounts")
        .and_then(Value::as_array)
        .ok_or_else(reject)?;
    let expected_mounts = [
        json!({"Type":"volume","Source":expected.runtime_secret_source,"Target":"/run/mb-release-secrets","ReadOnly":true,"VolumeOptions":{"Subpath":"runtime/releases"}}),
        json!({"Type":"volume","Source":expected.runtime_secret_source,"Target":"/run/mb-odoo-client-secrets","ReadOnly":true,"VolumeOptions":{"Subpath":"runtime/odoo-clients"}}),
    ];
    if mounts.len() != 2
        || expected_mounts
            .iter()
            .any(|m| mounts.iter().filter(|v| *v == m).count() != 1)
    {
        return Err(reject());
    }
    let mounted = inspect
        .get("Mounts")
        .and_then(Value::as_array)
        .ok_or_else(reject)?;
    if mounted.len() != 5 {
        return Err(reject());
    }
    for (destination, name, rw) in [
        ("/var/lib/odoo", expected.odoo_data_volume, true),
        ("/opt/mb-extension", expected.extension_volume, false),
        (
            "/run/mb-release-secrets",
            expected.runtime_secret_source,
            false,
        ),
        (
            "/run/mb-odoo-client-secrets",
            expected.runtime_secret_source,
            false,
        ),
    ] {
        let matches: Vec<_> = mounted
            .iter()
            .filter(|v| v.get("Destination").and_then(Value::as_str) == Some(destination))
            .collect();
        if matches.len() != 1
            || matches[0].get("Type").and_then(Value::as_str) != Some("volume")
            || matches[0].get("Name").and_then(Value::as_str) != Some(name)
            || matches[0].get("RW").and_then(Value::as_bool) != Some(rw)
        {
            return Err(reject());
        }
    }
    let extra = mounted
        .iter()
        .filter(|v| v.get("Destination").and_then(Value::as_str) == Some("/mnt/extra-addons"))
        .collect::<Vec<_>>();
    if extra.len() != 1
        || extra[0].get("Type").and_then(Value::as_str) != Some("volume")
        || !extra[0]
            .get("Name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        || extra[0].get("RW").and_then(Value::as_bool) != Some(true)
    {
        return Err(reject());
    }
    let networks = inspect
        .pointer("/NetworkSettings/Networks")
        .and_then(Value::as_object)
        .ok_or_else(reject)?;
    if networks.len() != 1 || !networks.contains_key(expected.network) {
        return Err(reject());
    }
    Ok(id.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Value {
        serde_json::from_str(include_str!("fixtures/created_initial_runtime.json")).unwrap()
    }
    fn expected() -> CandidateExpectation<'static> {
        CandidateExpectation {
            name: "mb-dev1-odoo-blue",
            image_ref: "docker.io/library/odoo@sha256:7fcd40c8638205f4844240397712ebbaa07918eb54f734f09e2c61274c3ae83f",
            image_config: "sha256:09e7bc64740590e083400ad0f96745ca7290e4fda6bfa1dd1dedc3cccd88e51b",
            config_digest: "sha256:3411e2d77003f091c36cb77b1c4e8c472ca6fa3f7b985267cc6e00bcd81a3351",
            extension_volume: "mb-dev1-ext-022f87956cb02453-ddf523fc35f7a78d",
            odoo_data_volume: "mb-dev1-odoo-data",
            runtime_secret_source: "mb-dev1-backup-secrets",
            network: "mb-dev1-runtime",
            role: "mb_runtime_94a4f480b8039dc9",
            control_url: "http://control-api:8080",
            configuration_name: "mb_runtime_94a4f480b8039dc9.conf",
            workspace: "mb-dev1",
            postgres_host: "postgres",
            postgres_port: "5432",
        }
    }
    #[test]
    fn actual_engine_created_candidate_is_exact() {
        let actual = fixture();
        assert!(inspect_created_candidate(&actual, &expected()).is_ok());
        // Engine's resolved volume Source is a host path; Name binds the volume identity.
        assert_ne!(actual["Mounts"][0]["Name"], actual["Mounts"][0]["Source"]);
    }
    #[test]
    fn running_started_drifted_or_extra_mount_candidates_fail_closed() {
        let actual = fixture();
        for (path, value) in [
            ("/State/Status", json!("exited")),
            ("/State/Running", json!(true)),
            ("/State/StartedAt", json!("2026-09-14T00:00:00Z")),
            ("/Image", json!("sha256:wrong")),
            ("/Config/Image", json!("odoo:19")),
            ("/Config/Labels/mb.config-digest", json!("sha256:wrong")),
            ("/Config/Env/2", json!("USER=postgres")),
            ("/Config/Cmd/0", json!("bash")),
            (
                "/HostConfig/Mounts/0/VolumeOptions/Subpath",
                json!("runtime"),
            ),
            ("/HostConfig/Mounts/0/ReadOnly", json!(false)),
            ("/Mounts/0/Name", json!("wrong-volume")),
            ("/Mounts/0/RW", json!(true)),
            ("/HostConfig/Privileged", json!(true)),
            ("/HostConfig/NetworkMode", json!("host")),
        ] {
            let mut changed = actual.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(
                inspect_created_candidate(&changed, &expected()).is_err(),
                "accepted drift: {path}"
            );
        }
        for path in ["/Config/Env", "/Mounts", "/HostConfig/Mounts"] {
            let mut changed = actual.clone();
            let values = changed.pointer_mut(path).unwrap().as_array_mut().unwrap();
            values.push(values[0].clone());
            assert!(
                inspect_created_candidate(&changed, &expected()).is_err(),
                "accepted duplicate: {path}"
            );
        }
    }
}
