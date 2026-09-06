//! Safe descriptor-relative adapters for immutable route generations.
//!
//! This module is deliberately neutral with respect to startup and release
//! publication protocols. Protocol modules own their identities and state;
//! `control-driver-os` owns the raw filesystem boundary, while this module owns
//! route-specific validation, bounds, digests, and selector semantics.
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path};

use control_driver_os::descriptor::{
    open_at_directory, open_directory, validate_directory, validate_symlink_at,
};
use sha2::{Digest as _, Sha256};

/// Direct child of the route root containing immutable generations.
pub const GENERATIONS_DIRECTORY: &str = "generations";
/// Symlink selecting the currently active generation.
pub const CURRENT_SELECTOR: &str = "current";
/// Maximum accepted bytes for one rendered route configuration.
pub const MAX_ROUTE_BYTES: usize = 65_536;
const MAX_SELECTOR_BYTES: usize = 128;
/// Required mode for the route root directory.
pub const ROUTE_ROOT_MODE: u32 = 0o750;
/// Required mode for the generations directory.
pub const GENERATIONS_MODE: u32 = 0o750;
/// Required mode while a generation is mutable and unpublished.
pub const STAGING_MODE: u32 = 0o700;
/// Required mode after a generation has been sealed.
pub const SEALED_MODE: u32 = 0o750;
/// Required mode for immutable generation files.
pub const FILE_MODE: u32 = 0o640;

/// Selector target and exact filesystem identity observed at admission.
///
/// Fields intentionally remain private so downstream code cannot forge an
/// observation without validation.
///
/// ```compile_fail
/// use control_driver::route_generation_fs::PriorSelector;
/// let _forged = PriorSelector {
///     target: "generations/forged".into(),
///     directory_dev: 1,
///     directory_ino: 1,
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriorSelector {
    target: String,
    directory_dev: u64,
    directory_ino: u64,
}

impl PriorSelector {
    /// Reconstructs a persisted observation after validating its target and identity.
    pub fn from_recorded(
        target: String,
        directory_device: u64,
        directory_inode: u64,
    ) -> io::Result<Self> {
        validate_selector_target(&target)?;
        if directory_device == 0 || directory_inode == 0 {
            return Err(invalid_input(
                "recorded selector directory identity is invalid",
            ));
        }
        Ok(Self {
            target,
            directory_dev: directory_device,
            directory_ino: directory_inode,
        })
    }

    /// Returns the validated direct-generation selector target.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Returns the recorded directory device identifier.
    pub fn directory_device(&self) -> u64 {
        self.directory_dev
    }

    /// Returns the recorded directory inode identifier.
    pub fn directory_inode(&self) -> u64 {
        self.directory_ino
    }
}

/// Read the live selector for durable admission evidence. The observation is
/// exact only when both reads agree and the target is a safe direct generation
/// directory on the route root filesystem.
pub fn observe_current_selector(route_root: &Path) -> io::Result<PriorSelector> {
    let root = open_directory(route_root)?;
    validate_directory(&root, ROUTE_ROOT_MODE, "route root")?;
    let generations = open_at_directory(&root, &cstring(GENERATIONS_DIRECTORY)?)?;
    validate_directory(
        &generations,
        GENERATIONS_MODE,
        "route generations directory",
    )?;
    ensure_same_filesystem(&root, &generations)?;
    observe_selector_from_handles(&root, &generations)
}

/// Re-open a selector target persisted by the database and bind it to its
/// current directory identity.
pub fn observe_generation_selector(route_root: &Path, target: &str) -> io::Result<PriorSelector> {
    let root = open_directory(route_root)?;
    validate_directory(&root, ROUTE_ROOT_MODE, "route root")?;
    let generations = open_at_directory(&root, &cstring(GENERATIONS_DIRECTORY)?)?;
    validate_directory(
        &generations,
        GENERATIONS_MODE,
        "route generations directory",
    )?;
    ensure_same_filesystem(&root, &generations)?;
    observe_selector_target(&generations, target.to_owned())
}

/// Validates the exact size, NUL, emptiness, and newline route-byte contract.
pub fn validate_route_bytes(contents: &[u8]) -> io::Result<()> {
    if contents.is_empty()
        || contents.len() > MAX_ROUTE_BYTES
        || contents.contains(&0)
        || !contents.ends_with(b"\n")
    {
        return Err(invalid_input(
            "route configuration must be bounded, non-empty, NUL-free, and newline terminated",
        ));
    }
    Ok(())
}

/// Validates a canonical lowercase SHA-256 digest string.
pub fn validate_digest(value: &str, description: &str) -> io::Result<()> {
    let valid = value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    });
    if valid {
        Ok(())
    } else {
        Err(invalid_input(format!("{description} is invalid")))
    }
}

/// Validates that a selector names exactly one safe generation child.
pub fn validate_selector_target(target: &str) -> io::Result<()> {
    let path = Path::new(target);
    let mut components = path.components();
    if components.next() != Some(Component::Normal(OsStr::new(GENERATIONS_DIRECTORY))) {
        return Err(invalid_state(
            "route selector escapes the generations directory",
        ));
    }
    let Some(Component::Normal(name)) = components.next() else {
        return Err(invalid_state("route selector has no generation name"));
    };
    if components.next().is_some()
        || name.is_empty()
        || name.as_bytes().len() > 64
        || !name
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    {
        return Err(invalid_state(
            "route selector target is not a direct generation child",
        ));
    }
    Ok(())
}

/// Returns the generation name from a validated selector target.
pub fn selector_generation_name(target: &str) -> io::Result<&str> {
    validate_selector_target(target)?;
    Path::new(target)
        .components()
        .nth(1)
        .and_then(|component| match component {
            Component::Normal(value) => value.to_str(),
            _ => None,
        })
        .ok_or_else(|| invalid_state("route selector generation name is invalid"))
}

/// Observes a stable selector twice through already validated directory handles.
pub fn observe_selector_from_handles(root: &File, generations: &File) -> io::Result<PriorSelector> {
    let selector = cstring(CURRENT_SELECTOR)?;
    let first = read_link_at(root, &selector)?;
    let observed = observe_selector_target(generations, first.clone())?;
    let second = read_link_at(root, &selector)?;
    if second != first {
        return Err(invalid_state("route selector changed during observation"));
    }
    Ok(observed)
}

/// Opens and identifies the sealed generation named by a selector target.
pub fn observe_selector_target(generations: &File, target: String) -> io::Result<PriorSelector> {
    let generation_name = selector_generation_name(&target)?;
    let selected = open_at_directory(generations, &cstring(generation_name)?)?;
    validate_directory(&selected, SEALED_MODE, "selected route generation")?;
    ensure_same_filesystem(generations, &selected)?;
    let metadata = selected.metadata()?;
    Ok(PriorSelector {
        target,
        directory_dev: metadata.dev(),
        directory_ino: metadata.ino(),
    })
}

/// Confirms that the live selector is a symlink to the exact expected generation.
pub fn validate_current_selector(root: &File, expected: &str) -> io::Result<()> {
    let name = cstring(CURRENT_SELECTOR)?;
    validate_symlink_at(root, &name)?;
    let observed = read_link_at(root, &name)?;
    validate_selector_target(&observed)?;
    if observed != expected {
        return Err(invalid_state(
            "selected route generation does not match candidate",
        ));
    }
    Ok(())
}

/// Computes the canonical lowercase SHA-256 digest of exact bytes.
#[must_use]
pub fn digest_bytes(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// Rejects a child directory that crosses the parent's filesystem boundary.
pub fn ensure_same_filesystem(parent: &File, child: &File) -> io::Result<()> {
    if parent.metadata()?.dev() != child.metadata()?.dev() {
        return Err(invalid_state(
            "route generation crosses a filesystem boundary",
        ));
    }
    Ok(())
}

/// Converts a validated filesystem component to its descriptor API representation.
pub fn cstring(value: impl AsRef<str>) -> io::Result<CString> {
    CString::new(value.as_ref()).map_err(|_| invalid_input("filesystem name contains a NUL"))
}

/// Reads one bounded UTF-8 symlink target relative to a directory handle.
pub fn read_link_at(parent: &File, name: &CString) -> io::Result<String> {
    let bytes = control_driver_os::descriptor::read_link_at(parent, name, MAX_SELECTOR_BYTES)?;
    String::from_utf8(bytes).map_err(|_| invalid_state("route selector target is not UTF-8"))
}

/// Reads a regular file without accepting more than the supplied byte bound.
pub fn read_bounded(file: File, bound: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(u64::try_from(bound + 1).map_err(io::Error::other)?)
        .read_to_end(&mut bytes)?;
    if bytes.len() > bound {
        return Err(invalid_state("generation file exceeds its bound"));
    }
    Ok(bytes)
}

/// Visits each UTF-8 generation entry through the descriptor implementation.
pub fn visit_generation_entries(
    directory: &File,
    visitor: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    control_driver_os::descriptor::visit_utf8_entries(
        directory,
        "startup generation contains a non-UTF-8 name",
        visitor,
    )
}

/// Constructs a stable invalid-input filesystem error.
pub fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

/// Constructs a stable invalid-state filesystem error.
pub fn invalid_state(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

/// Identity configuration validation error with the legacy non-secret driver message.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
#[error("{0}")]
pub struct GenerationIdentityError(pub String);

impl GenerationIdentityError {
    fn internal(_error: impl std::fmt::Display) -> Self {
        Self("deployment backend unavailable".into())
    }
}

const IDENTITY_SERVER_END: &[u8] = b"';\n  }\n  location / { return 404; }\n}\n";
/// Immutable release-overlay generation identity filename.
pub const RELEASE_OVERLAY_GENERATION_FILE: &str = "mb-release-overlay-generation.conf";
/// Immutable full-route-set generation identity filename.
pub const ROUTE_SET_GENERATION_FILE: &str = "mb-route-generation.conf";

/// Identity embedded in a startup route generation.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GatewayGenerationIdentity {
    /// Unique startup effect which created the generation.
    pub effect_run_id: uuid::Uuid,
    /// Digest of the exact sealed generation.
    pub sealed_digest: String,
}

impl GatewayGenerationIdentity {
    /// Validates the complete startup generation identity.
    pub fn validate(&self) -> Result<(), GenerationIdentityError> {
        if self.effect_run_id.is_nil() {
            return Err(GenerationIdentityError::internal(
                "gateway generation identity is invalid",
            ));
        }
        validate_identity_digest(&self.sealed_digest, "gateway generation digest is invalid")
    }
}

/// Blue/green runtime slot selected by a release generation.
#[derive(Clone, Copy, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseTargetSlot {
    /// Blue runtime slot.
    Blue,
    /// Green runtime slot.
    Green,
}

impl ReleaseTargetSlot {
    /// Parses the canonical slot name.
    pub fn parse(value: &str) -> Result<Self, GenerationIdentityError> {
        match value {
            "blue" => Ok(Self::Blue),
            "green" => Ok(Self::Green),
            _ => Err(GenerationIdentityError::internal(
                "release target slot is invalid",
            )),
        }
    }

    /// Returns the canonical slot name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blue => "blue",
            Self::Green => "green",
        }
    }
}

/// Purpose of an immutable release-overlay generation.
#[derive(Clone, Copy, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseOverlayKind {
    /// Maintenance overlay.
    Maintenance,
    /// Candidate release overlay.
    Candidate,
}

impl ReleaseOverlayKind {
    /// Returns the canonical persistence name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Maintenance => "maintenance",
            Self::Candidate => "candidate",
        }
    }
}

/// Durable authority embedded in an immutable release-overlay generation.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReleaseOverlayGenerationIdentity {
    /// Protocol version, currently one.
    pub protocol_version: u8,
    /// Fleet run authorizing the overlay.
    pub fleet_run_id: uuid::Uuid,
    /// Exact driver operation authorizing the overlay.
    pub driver_operation_id: uuid::Uuid,
    /// Original global fencing token.
    pub original_global_fence_token: i64,
    /// Overlay purpose.
    pub overlay_kind: ReleaseOverlayKind,
    /// Digest of the complete route set.
    pub route_set_digest: String,
    /// Target runtime slot.
    pub target_slot: ReleaseTargetSlot,
}

impl ReleaseOverlayGenerationIdentity {
    /// Constructs and validates a release-overlay identity.
    pub fn new(
        fleet_run_id: uuid::Uuid,
        driver_operation_id: uuid::Uuid,
        original_global_fence_token: i64,
        overlay_kind: ReleaseOverlayKind,
        route_set_digest: String,
        target_slot: &str,
    ) -> Result<Self, GenerationIdentityError> {
        let identity = Self {
            protocol_version: 1,
            fleet_run_id,
            driver_operation_id,
            original_global_fence_token,
            overlay_kind,
            route_set_digest,
            target_slot: ReleaseTargetSlot::parse(target_slot)?,
        };
        identity.validate()?;
        Ok(identity)
    }

    /// Validates all release-overlay authority and digest fields.
    pub fn validate(&self) -> Result<(), GenerationIdentityError> {
        if self.protocol_version != 1
            || self.fleet_run_id.is_nil()
            || self.driver_operation_id.is_nil()
            || self.original_global_fence_token <= 0
        {
            return Err(GenerationIdentityError::internal(
                "release overlay generation identity is invalid",
            ));
        }
        validate_identity_digest(
            &self.route_set_digest,
            "gateway generation digest is invalid",
        )
    }
}

/// Durable source of an immutable full-route-set generation.
#[derive(Clone, Copy, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouteSetPublicationKind {
    /// Ordinary projection publication.
    Projection,
    /// Recovery maintenance publication.
    RecoveryMaintenance,
    /// Recovery restore publication.
    RecoveryRestore,
    /// Fleet startup publication.
    Startup,
}

impl RouteSetPublicationKind {
    /// Returns the canonical persistence name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Projection => "projection",
            Self::RecoveryMaintenance => "recovery_maintenance",
            Self::RecoveryRestore => "recovery_restore",
            Self::Startup => "startup",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RouteSetPublicationScope {
    Fleet {
        startup_effect_run_id: uuid::Uuid,
    },
    Workshop {
        target_workshop_id: uuid::Uuid,
        target_route_fence_token: i64,
    },
}

/// Exact authority embedded in a complete immutable route set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSetGenerationIdentity {
    /// Protocol version, currently one.
    pub protocol_version: u8,
    /// Durable publication identity.
    pub publication_id: uuid::Uuid,
    /// Closed publication purpose.
    pub publication_kind: RouteSetPublicationKind,
    /// Original global fencing token.
    pub global_fence_token: i64,
    /// Digest of the complete route set.
    pub route_set_digest: String,
    scope: RouteSetPublicationScope,
}

impl RouteSetGenerationIdentity {
    /// Constructs a workshop-scoped generation identity.
    pub fn new(
        publication_id: uuid::Uuid,
        publication_kind: RouteSetPublicationKind,
        global_fence_token: i64,
        target_workshop_id: uuid::Uuid,
        target_route_fence_token: i64,
        route_set_digest: String,
    ) -> Result<Self, GenerationIdentityError> {
        let identity = Self {
            protocol_version: 1,
            publication_id,
            publication_kind,
            global_fence_token,
            route_set_digest,
            scope: RouteSetPublicationScope::Workshop {
                target_workshop_id,
                target_route_fence_token,
            },
        };
        identity.validate()?;
        Ok(identity)
    }

    /// Constructs a fleet-startup generation identity.
    pub fn new_startup(
        publication_id: uuid::Uuid,
        startup_effect_run_id: uuid::Uuid,
        global_fence_token: i64,
        route_set_digest: String,
    ) -> Result<Self, GenerationIdentityError> {
        let identity = Self {
            protocol_version: 1,
            publication_id,
            publication_kind: RouteSetPublicationKind::Startup,
            global_fence_token,
            route_set_digest,
            scope: RouteSetPublicationScope::Fleet {
                startup_effect_run_id,
            },
        };
        identity.validate()?;
        Ok(identity)
    }

    /// Validates scope, identity, fence, and digest invariants.
    pub fn validate(&self) -> Result<(), GenerationIdentityError> {
        let scope_valid = match (self.publication_kind, &self.scope) {
            (
                RouteSetPublicationKind::Startup,
                RouteSetPublicationScope::Fleet {
                    startup_effect_run_id,
                },
            ) => !startup_effect_run_id.is_nil(),
            (
                RouteSetPublicationKind::Projection
                | RouteSetPublicationKind::RecoveryMaintenance
                | RouteSetPublicationKind::RecoveryRestore,
                RouteSetPublicationScope::Workshop {
                    target_workshop_id,
                    target_route_fence_token,
                },
            ) => !target_workshop_id.is_nil() && *target_route_fence_token > 0,
            _ => false,
        };
        if self.protocol_version != 1
            || self.publication_id.is_nil()
            || self.global_fence_token <= 0
            || !scope_valid
        {
            return Err(GenerationIdentityError::internal(
                "route-set generation identity is invalid",
            ));
        }
        validate_identity_digest(
            &self.route_set_digest,
            "route-set generation digest is invalid",
        )
    }

    /// Returns the startup effect for a fleet-scoped identity.
    pub const fn startup_effect_run_id(&self) -> Option<uuid::Uuid> {
        match &self.scope {
            RouteSetPublicationScope::Fleet {
                startup_effect_run_id,
            } => Some(*startup_effect_run_id),
            RouteSetPublicationScope::Workshop { .. } => None,
        }
    }

    /// Returns the workshop for a workshop-scoped identity.
    pub const fn target_workshop_id(&self) -> Option<uuid::Uuid> {
        match &self.scope {
            RouteSetPublicationScope::Fleet { .. } => None,
            RouteSetPublicationScope::Workshop {
                target_workshop_id, ..
            } => Some(*target_workshop_id),
        }
    }

    /// Returns the route fence for a workshop-scoped identity.
    pub const fn target_route_fence_token(&self) -> Option<i64> {
        match &self.scope {
            RouteSetPublicationScope::Fleet { .. } => None,
            RouteSetPublicationScope::Workshop {
                target_route_fence_token,
                ..
            } => Some(*target_route_fence_token),
        }
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct StartupRouteSetGenerationIdentityWire {
    protocol_version: u8,
    publication_id: uuid::Uuid,
    publication_kind: RouteSetPublicationKind,
    startup_effect_run_id: uuid::Uuid,
    global_fence_token: i64,
    route_set_digest: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct WorkshopRouteSetGenerationIdentityWire {
    protocol_version: u8,
    publication_id: uuid::Uuid,
    publication_kind: RouteSetPublicationKind,
    global_fence_token: i64,
    target_workshop_id: uuid::Uuid,
    target_route_fence_token: i64,
    route_set_digest: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(untagged)]
enum RouteSetGenerationIdentityWire {
    Startup(StartupRouteSetGenerationIdentityWire),
    Workshop(WorkshopRouteSetGenerationIdentityWire),
}

impl serde::Serialize for RouteSetGenerationIdentity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match &self.scope {
            RouteSetPublicationScope::Fleet {
                startup_effect_run_id,
            } => StartupRouteSetGenerationIdentityWire {
                protocol_version: self.protocol_version,
                publication_id: self.publication_id,
                publication_kind: self.publication_kind,
                startup_effect_run_id: *startup_effect_run_id,
                global_fence_token: self.global_fence_token,
                route_set_digest: self.route_set_digest.clone(),
            }
            .serialize(serializer),
            RouteSetPublicationScope::Workshop {
                target_workshop_id,
                target_route_fence_token,
            } => WorkshopRouteSetGenerationIdentityWire {
                protocol_version: self.protocol_version,
                publication_id: self.publication_id,
                publication_kind: self.publication_kind,
                global_fence_token: self.global_fence_token,
                target_workshop_id: *target_workshop_id,
                target_route_fence_token: *target_route_fence_token,
                route_set_digest: self.route_set_digest.clone(),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> serde::Deserialize<'de> for RouteSetGenerationIdentity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let identity = match RouteSetGenerationIdentityWire::deserialize(deserializer)? {
            RouteSetGenerationIdentityWire::Startup(wire) => Self {
                protocol_version: wire.protocol_version,
                publication_id: wire.publication_id,
                publication_kind: wire.publication_kind,
                global_fence_token: wire.global_fence_token,
                route_set_digest: wire.route_set_digest,
                scope: RouteSetPublicationScope::Fleet {
                    startup_effect_run_id: wire.startup_effect_run_id,
                },
            },
            RouteSetGenerationIdentityWire::Workshop(wire) => Self {
                protocol_version: wire.protocol_version,
                publication_id: wire.publication_id,
                publication_kind: wire.publication_kind,
                global_fence_token: wire.global_fence_token,
                route_set_digest: wire.route_set_digest,
                scope: RouteSetPublicationScope::Workshop {
                    target_workshop_id: wire.target_workshop_id,
                    target_route_fence_token: wire.target_route_fence_token,
                },
            },
        };
        identity.validate().map_err(serde::de::Error::custom)?;
        Ok(identity)
    }
}

/// Tagged identity served by every immutable route worker generation.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "identity", rename_all = "snake_case")]
pub enum RunningRouteWorkerIdentity {
    /// Startup generation.
    Startup(GatewayGenerationIdentity),
    /// Release-overlay generation.
    ReleaseOverlay(ReleaseOverlayGenerationIdentity),
    /// Full-route-set generation.
    RouteSet(RouteSetGenerationIdentity),
}

/// Renders the canonical startup identity Nginx snippet.
pub fn gateway_generation_config(
    identity: &GatewayGenerationIdentity,
) -> Result<String, GenerationIdentityError> {
    identity.validate()?;
    render_identity_config(
        8081,
        "/_mb/generation",
        identity,
        RunningRouteWorkerIdentity::Startup(identity.clone()),
        1024,
        "gateway generation identity exceeded its bound",
    )
}

/// Parses the exact canonical startup identity Nginx snippet.
pub fn parse_gateway_generation_config(
    bytes: &[u8],
) -> Result<GatewayGenerationIdentity, GenerationIdentityError> {
    parse_identity_config(
        bytes,
        8081,
        "/_mb/generation",
        "gateway generation identity",
        "gateway generation configuration exceeded its bound",
        parse_gateway_generation,
        gateway_generation_config,
    )
}

/// Parses a bounded startup identity observed from the running worker.
pub fn parse_gateway_generation(
    bytes: &[u8],
) -> Result<GatewayGenerationIdentity, GenerationIdentityError> {
    let identity: GatewayGenerationIdentity = parse_bounded_json(
        bytes,
        1024,
        "gateway generation observation exceeded its bound",
        "invalid gateway generation observation",
    )?;
    identity.validate()?;
    Ok(identity)
}

/// Renders the canonical release-overlay identity Nginx snippet.
pub fn release_overlay_generation_config(
    identity: &ReleaseOverlayGenerationIdentity,
) -> Result<String, GenerationIdentityError> {
    identity.validate()?;
    render_identity_config(
        8083,
        "/_mb/release-overlay-generation",
        identity,
        RunningRouteWorkerIdentity::ReleaseOverlay(identity.clone()),
        1024,
        "release overlay generation identity exceeded its bound",
    )
}

/// Parses the exact canonical release-overlay identity Nginx snippet.
pub fn parse_release_overlay_generation_config(
    bytes: &[u8],
) -> Result<ReleaseOverlayGenerationIdentity, GenerationIdentityError> {
    parse_identity_config(
        bytes,
        8083,
        "/_mb/release-overlay-generation",
        "release overlay identity",
        "release overlay generation configuration exceeded its bound",
        parse_release_overlay_generation,
        release_overlay_generation_config,
    )
}

/// Parses a bounded release-overlay identity observed from the running worker.
pub fn parse_release_overlay_generation(
    bytes: &[u8],
) -> Result<ReleaseOverlayGenerationIdentity, GenerationIdentityError> {
    let identity: ReleaseOverlayGenerationIdentity = parse_bounded_json(
        bytes,
        1024,
        "release overlay generation observation exceeded its bound",
        "invalid release overlay generation observation",
    )?;
    identity.validate()?;
    Ok(identity)
}

/// Renders the canonical full-route-set identity Nginx snippet.
pub fn route_set_generation_config(
    identity: &RouteSetGenerationIdentity,
) -> Result<String, GenerationIdentityError> {
    identity.validate()?;
    render_identity_config(
        8084,
        "/_mb/route-generation",
        identity,
        RunningRouteWorkerIdentity::RouteSet(identity.clone()),
        1024,
        "route-set generation identity exceeded its bound",
    )
}

/// Parses the exact canonical full-route-set identity Nginx snippet.
pub fn parse_route_set_generation_config(
    bytes: &[u8],
) -> Result<RouteSetGenerationIdentity, GenerationIdentityError> {
    parse_identity_config(
        bytes,
        8084,
        "/_mb/route-generation",
        "route-set generation identity",
        "route-set generation configuration exceeded its bound",
        parse_route_set_generation,
        route_set_generation_config,
    )
}

/// Parses a bounded route-set identity observed from the running worker.
pub fn parse_route_set_generation(
    bytes: &[u8],
) -> Result<RouteSetGenerationIdentity, GenerationIdentityError> {
    let identity: RouteSetGenerationIdentity = parse_bounded_json(
        bytes,
        1024,
        "route-set generation observation exceeded its bound",
        "invalid route-set generation observation",
    )?;
    identity.validate()?;
    Ok(identity)
}

fn render_identity_config<T: serde::Serialize>(
    port: u16,
    path: &str,
    primary: &T,
    universal: RunningRouteWorkerIdentity,
    bound: usize,
    bound_error: &str,
) -> Result<String, GenerationIdentityError> {
    let body = serde_json::to_string(primary)
        .map_err(|error| GenerationIdentityError::internal(error.to_string()))?;
    if body.len() > bound {
        return Err(GenerationIdentityError::internal(bound_error));
    }
    let universal = running_route_worker_identity_config(&universal)?;
    Ok(format!(
        "server {{\n  listen 127.0.0.1:{port};\n  server_name _;\n  location = {path} {{\n    default_type application/json;\n    add_header Cache-Control 'no-store' always;\n    return 200 '{body}';\n  }}\n  location / {{ return 404; }}\n}}\n{universal}"
    ))
}

/// Renders the canonical universal route-worker identity Nginx snippet.
pub fn running_route_worker_identity_config(
    identity: &RunningRouteWorkerIdentity,
) -> Result<String, GenerationIdentityError> {
    match identity {
        RunningRouteWorkerIdentity::Startup(value) => value.validate()?,
        RunningRouteWorkerIdentity::ReleaseOverlay(value) => value.validate()?,
        RunningRouteWorkerIdentity::RouteSet(value) => value.validate()?,
    }
    let body = serde_json::to_string(identity)
        .map_err(|error| GenerationIdentityError::internal(error.to_string()))?;
    if body.len() > 2048 {
        return Err(GenerationIdentityError::internal(
            "route worker identity exceeded its bound",
        ));
    }
    Ok(format!(
        "server {{\n  listen 127.0.0.1:8085;\n  server_name _;\n  location = /_mb/route-worker-identity {{\n    default_type application/json;\n    add_header Cache-Control 'no-store' always;\n    return 200 '{body}';\n  }}\n  location / {{ return 404; }}\n}}\n"
    ))
}

/// Parses a bounded, closed and canonical universal route-worker identity.
pub fn parse_running_route_worker_identity(
    bytes: &[u8],
) -> Result<RunningRouteWorkerIdentity, GenerationIdentityError> {
    if bytes.len() > 2048 {
        return Err(GenerationIdentityError::internal(
            "route worker identity observation exceeded its bound",
        ));
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| {
        GenerationIdentityError::internal("invalid route worker identity observation")
    })?;
    let object = value.as_object().ok_or_else(|| {
        GenerationIdentityError::internal("invalid route worker identity observation")
    })?;
    if object.len() != 2 || !object.contains_key("kind") || !object.contains_key("identity") {
        return Err(GenerationIdentityError::internal(
            "invalid route worker identity observation",
        ));
    }
    let identity: RunningRouteWorkerIdentity = serde_json::from_value(value).map_err(|_| {
        GenerationIdentityError::internal("invalid route worker identity observation")
    })?;
    match &identity {
        RunningRouteWorkerIdentity::Startup(value) => value.validate()?,
        RunningRouteWorkerIdentity::ReleaseOverlay(value) => value.validate()?,
        RunningRouteWorkerIdentity::RouteSet(value) => value.validate()?,
    }
    if serde_json::to_vec(&identity)
        .map_err(|error| GenerationIdentityError::internal(error.to_string()))?
        != bytes
    {
        return Err(GenerationIdentityError::internal(
            "route worker identity observation is not canonical",
        ));
    }
    Ok(identity)
}

fn parse_identity_config<T>(
    bytes: &[u8],
    port: u16,
    path: &str,
    description: &str,
    bound_error: &str,
    parse: impl FnOnce(&[u8]) -> Result<T, GenerationIdentityError>,
    render: impl FnOnce(&T) -> Result<String, GenerationIdentityError>,
) -> Result<T, GenerationIdentityError> {
    if bytes.len() > MAX_ROUTE_BYTES {
        return Err(GenerationIdentityError::internal(bound_error));
    }
    let prefix = format!(
        "server {{\n  listen 127.0.0.1:{port};\n  server_name _;\n  location = {path} {{\n    default_type application/json;\n    add_header Cache-Control 'no-store' always;\n    return 200 '"
    );
    let rest = bytes.strip_prefix(prefix.as_bytes()).ok_or_else(|| {
        GenerationIdentityError::internal(format!("invalid {description} configuration"))
    })?;
    let end = rest
        .windows(IDENTITY_SERVER_END.len())
        .position(|window| window == IDENTITY_SERVER_END)
        .ok_or_else(|| {
            GenerationIdentityError::internal(format!("invalid {description} configuration"))
        })?;
    let identity = parse(&rest[..end])?;
    if render(&identity)?.as_bytes() != bytes {
        return Err(GenerationIdentityError::internal(format!(
            "{description} is not canonical"
        )));
    }
    Ok(identity)
}

fn parse_bounded_json<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    bound: usize,
    bound_error: &str,
    parse_error: &str,
) -> Result<T, GenerationIdentityError> {
    if bytes.len() > bound {
        return Err(GenerationIdentityError::internal(bound_error));
    }
    serde_json::from_slice(bytes).map_err(|_| GenerationIdentityError::internal(parse_error))
}

fn validate_identity_digest(value: &str, message: &str) -> Result<(), GenerationIdentityError> {
    let valid = value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    if valid {
        Ok(())
    } else {
        Err(GenerationIdentityError::internal(message))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::PathBuf;

    use super::*;

    struct TemporaryRouteRoot(PathBuf);

    impl TemporaryRouteRoot {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "control-driver-route-generation-{}",
                uuid::Uuid::new_v4()
            ));
            fs::create_dir(&path).expect("create route root");
            fs::set_permissions(&path, fs::Permissions::from_mode(ROUTE_ROOT_MODE))
                .expect("set route root mode");
            Self(path)
        }
    }

    impl Drop for TemporaryRouteRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn route_bytes_and_digest_preserve_exact_contract() {
        assert!(validate_route_bytes(b"route\n").is_ok());
        assert!(validate_route_bytes(b"").is_err());
        assert!(validate_route_bytes(b"route").is_err());
        assert!(validate_route_bytes(b"route\0\n").is_err());
        let mut maximum = vec![b'a'; MAX_ROUTE_BYTES];
        *maximum.last_mut().expect("non-empty maximum") = b'\n';
        assert!(validate_route_bytes(&maximum).is_ok());
        let mut oversized = vec![b'a'; MAX_ROUTE_BYTES + 1];
        *oversized.last_mut().expect("non-empty oversized route") = b'\n';
        assert!(validate_route_bytes(&oversized).is_err());
        assert_eq!(
            digest_bytes(b"route\n"),
            "sha256:14efb72cccd6d3b17ec0d8f85d1283e032ccd2112efa329dfc50a0dcbc1f10e5"
        );
        assert!(validate_digest(&digest_bytes(b"route\n"), "route digest").is_ok());
        assert!(validate_digest(&format!("sha256:{}", "A".repeat(64)), "route digest").is_err());
    }

    #[test]
    fn selector_validation_rejects_substitution_and_invalid_recorded_identity() {
        assert_eq!(
            selector_generation_name("generations/release-123").unwrap(),
            "release-123"
        );
        for substituted in [
            "release-123",
            "generations/../release-123",
            "generations/release-123/nested",
            "generations/release_123",
            "/generations/release-123",
        ] {
            assert!(
                validate_selector_target(substituted).is_err(),
                "{substituted}"
            );
        }
        assert!(PriorSelector::from_recorded("generations/release-123".into(), 0, 1).is_err());
        assert!(PriorSelector::from_recorded("generations/release-123".into(), 1, 0).is_err());
    }

    #[test]
    fn observation_binds_exact_selector_identity_and_modes() {
        let root = TemporaryRouteRoot::new();
        let generations = root.0.join(GENERATIONS_DIRECTORY);
        let selected = generations.join("release-123");
        fs::create_dir(&generations).expect("create generations directory");
        fs::set_permissions(&generations, fs::Permissions::from_mode(GENERATIONS_MODE))
            .expect("set generations mode");
        fs::create_dir(&selected).expect("create selected generation");
        fs::set_permissions(&selected, fs::Permissions::from_mode(SEALED_MODE))
            .expect("seal selected generation");
        symlink("generations/release-123", root.0.join(CURRENT_SELECTOR)).expect("create selector");

        let observed = observe_current_selector(&root.0).expect("observe exact selector");
        let metadata = selected.metadata().expect("selected metadata");
        assert_eq!(observed.target(), "generations/release-123");
        assert_eq!(observed.directory_device(), metadata.dev());
        assert_eq!(observed.directory_inode(), metadata.ino());
        let root_handle = open_directory(&root.0).expect("open route root");
        assert!(validate_current_selector(&root_handle, "generations/release-123").is_ok());
        assert!(validate_current_selector(&root_handle, "generations/release-456").is_err());

        fs::set_permissions(&selected, fs::Permissions::from_mode(STAGING_MODE))
            .expect("substitute staging mode");
        assert!(observe_current_selector(&root.0).is_err());
    }

    #[test]
    fn identity_renderers_and_parsers_preserve_canonical_protocol_and_bounds() {
        let startup = GatewayGenerationIdentity {
            effect_run_id: uuid::Uuid::new_v4(),
            sealed_digest: format!("sha256:{}", "a".repeat(64)),
        };
        let overlay = ReleaseOverlayGenerationIdentity::new(
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            7,
            ReleaseOverlayKind::Candidate,
            format!("sha256:{}", "b".repeat(64)),
            "green",
        )
        .unwrap();
        let route_set = RouteSetGenerationIdentity::new(
            uuid::Uuid::new_v4(),
            RouteSetPublicationKind::Projection,
            9,
            uuid::Uuid::new_v4(),
            11,
            format!("sha256:{}", "c".repeat(64)),
        )
        .unwrap();

        let startup_config = gateway_generation_config(&startup).unwrap();
        assert_eq!(
            parse_gateway_generation_config(startup_config.as_bytes()).unwrap(),
            startup
        );
        let overlay_config = release_overlay_generation_config(&overlay).unwrap();
        assert_eq!(
            parse_release_overlay_generation_config(overlay_config.as_bytes()).unwrap(),
            overlay
        );
        let route_set_config = route_set_generation_config(&route_set).unwrap();
        assert_eq!(
            parse_route_set_generation_config(route_set_config.as_bytes()).unwrap(),
            route_set
        );

        for identity in [
            RunningRouteWorkerIdentity::Startup(startup),
            RunningRouteWorkerIdentity::ReleaseOverlay(overlay),
            RunningRouteWorkerIdentity::RouteSet(route_set),
        ] {
            let bytes = serde_json::to_vec(&identity).unwrap();
            assert_eq!(
                parse_running_route_worker_identity(&bytes).unwrap(),
                identity
            );
            assert!(
                running_route_worker_identity_config(&identity)
                    .unwrap()
                    .contains("listen 127.0.0.1:8085;")
            );
        }

        assert!(parse_gateway_generation(&vec![b'x'; 1025]).is_err());
        assert!(parse_release_overlay_generation(br#"{"unknown":true}"#).is_err());
        assert!(parse_route_set_generation(b"not-json").is_err());
        assert!(
            parse_running_route_worker_identity(
                br#"{"kind":"startup","identity":{},"extra":true}"#
            )
            .is_err()
        );
        assert!(parse_gateway_generation_config(&vec![b'x'; MAX_ROUTE_BYTES + 1]).is_err());
        assert_eq!(
            parse_gateway_generation_config(format!("{startup_config}\n").as_bytes()),
            Err(GenerationIdentityError(
                "deployment backend unavailable".into()
            ))
        );
    }
}
