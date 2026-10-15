use super::observe_prior;
use crate::route_generation_fs::{
    RouteSetPublicationKind, RunningRouteWorkerIdentity, observe_current_selector,
};
use crate::route_set_generation_fs::{RouteSetGenerationDirectory, RouteSetGenerationIntent};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("route-prior-observation-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("generations/boot-live")).unwrap();
        for path in [&root, &root.join("generations")] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750)).unwrap();
        }
        std::fs::set_permissions(
            root.join("generations/boot-live"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        symlink("generations/boot-live", root.join("current")).unwrap();
        Self(root)
    }

    fn publish(&self, startup: bool) -> RunningRouteWorkerIdentity {
        let prior = observe_current_selector(&self.0).unwrap();
        let workshop = Uuid::new_v4();
        let intent = if startup {
            RouteSetGenerationIntent::new_startup(Uuid::new_v4(), Uuid::new_v4(), 7).unwrap()
        } else {
            RouteSetGenerationIntent::new(
                Uuid::new_v4(),
                RouteSetPublicationKind::Projection,
                8,
                workshop,
                3,
            )
            .unwrap()
        };
        let mut generation = RouteSetGenerationDirectory::create_or_open(&self.0, intent).unwrap();
        let mut sealer = generation.begin_seal().unwrap();
        if !startup {
            sealer
                .stage_present(
                    workshop,
                    2,
                    &format!("sha256:{}", "a".repeat(64)),
                    &format!("sha256:{}", "b".repeat(64)),
                    b"server { return 204; }\n",
                )
                .unwrap();
        }
        let plan = sealer.finish().unwrap();
        let sealed = generation.seal(plan).unwrap();
        let identity = sealed.evidence().identity.clone();
        let _published = sealed.publish(&prior).unwrap();
        RunningRouteWorkerIdentity::RouteSet(identity)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fn writable(path: &Path) {
            if let Ok(entries) = std::fs::read_dir(path) {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750));
                for entry in entries.flatten() {
                    if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                        writable(&entry.path());
                    }
                }
            }
        }
        writable(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn prior_observation_accepts_selected_startup_and_projection_identity() {
    for startup in [true, false] {
        let fixture = Fixture::new();
        let identity = fixture.publish(startup);
        let expected_selector = observe_current_selector(&fixture.0).unwrap();
        let RunningRouteWorkerIdentity::RouteSet(expected) = &identity else {
            unreachable!()
        };
        let expected_json = serde_json::to_value(expected).unwrap();
        let (selector, loaded) = observe_prior(&fixture.0, async || Ok(identity.clone()))
            .await
            .unwrap();
        assert_eq!(selector, expected_selector);
        assert_eq!(loaded, expected_json);
        assert!(
            loaded.get("kind").is_none(),
            "database evidence must contain the inner identity"
        );
    }
}

#[tokio::test]
async fn prior_observation_rejects_wrong_running_generation() {
    let fixture = Fixture::new();
    let wrong = fixture.publish(true);
    fixture.publish(false);
    assert!(observe_prior(&fixture.0, async || Ok(wrong)).await.is_err());
}

#[tokio::test]
async fn prior_observation_rejects_selector_change_during_gateway_read() {
    let fixture = Fixture::new();
    let original = fixture.publish(true);
    assert!(
        observe_prior(&fixture.0, async || {
            fixture.publish(false);
            Ok(original)
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn prior_observation_rejects_uninitialized_boot_selector() {
    let fixture = Fixture::new();
    assert!(
        observe_prior(&fixture.0, async || {
            panic!("boot-live must be rejected before any gateway identity is accepted")
        })
        .await
        .is_err()
    );
}
