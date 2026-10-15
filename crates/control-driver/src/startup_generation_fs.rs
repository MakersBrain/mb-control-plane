//! Filesystem half of staged startup route publication.
//!
//! This module contains no database access. Keeping it separate lets the
//! durable protocol authenticate transitions while filesystem code enforces
//! path, sealing, selector, and disposal invariants at the effect boundary.
#![allow(dead_code)]
#![allow(missing_docs)] // Compatibility surface remains documented at protocol call sites.

use std::fs::File;
use std::io::{self, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::route_generation_fs::{
    CURRENT_SELECTOR, FILE_MODE, GENERATIONS_DIRECTORY, GENERATIONS_MODE, MAX_ROUTE_BYTES,
    ROUTE_ROOT_MODE, SEALED_MODE, STAGING_MODE, cstring, digest_bytes, ensure_same_filesystem,
    invalid_input, invalid_state, observe_selector_from_handles, observe_selector_target,
    read_bounded, read_link_at, selector_generation_name, validate_current_selector,
    validate_digest, validate_route_bytes, validate_selector_target, visit_generation_entries,
};
use crate::route_generation_fs::{
    GatewayGenerationIdentity, gateway_generation_config, parse_gateway_generation_config,
};
pub use crate::route_generation_fs::{
    PriorSelector, observe_current_selector, observe_generation_selector,
};
use control_driver_os::descriptor::{
    create_at_file, mkdir_at, open_at_directory, open_at_file, open_directory, rename_exchange,
    symlink_at, unlink_at, validate_directory, validate_regular_file,
};

pub const STARTUP_GATEWAY_GENERATION_FILE: &str = "mb-generation.conf";
const PUBLICATION_MARKER_FILE: &str = ".publication-started-v1";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StartupGenerationName(String);

impl StartupGenerationName {
    /// Names the generation a startup publication owns.
    ///
    /// The route-set protocol names a generation after its publication
    /// identity and kind, and returns that selector from admission. The
    /// directory on disk has to carry the same name, or the selector the
    /// driver seals will not be the one the protocol froze.
    pub fn for_publication(publication_id: Uuid) -> Self {
        Self(
            crate::route_set_generation_fs::RouteSetGenerationName::new(
                publication_id,
                crate::route_generation_fs::RouteSetPublicationKind::Startup,
            )
            .as_str()
            .to_owned(),
        )
    }

    fn selector_target(&self) -> String {
        format!("{GENERATIONS_DIRECTORY}/{}", self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Read the generation identity bound to an already observed selector.
/// `boot-live` is the sole legacy generation allowed to have no identity;
/// every staged generation must contain the exact canonical Nginx snippet.
pub fn observe_prior_gateway_identity(
    route_root: &Path,
    prior: &PriorSelector,
) -> io::Result<Option<GatewayGenerationIdentity>> {
    let directory = observed_prior_directory(route_root, prior)?;
    let identity_file = match open_at_file(&directory, &cstring(STARTUP_GATEWAY_GENERATION_FILE)?) {
        Ok(file) => file,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && prior.target() == "generations/boot-live" =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    validate_regular_file(&identity_file, FILE_MODE, "prior generation identity")?;
    let bytes = read_bounded(identity_file, MAX_ROUTE_BYTES)?;
    parse_gateway_generation_config(&bytes)
        .map(Some)
        .map_err(|error| io::Error::other(error.0))
}

fn observed_prior_directory(route_root: &Path, prior: &PriorSelector) -> io::Result<File> {
    let root = open_directory(route_root)?;
    validate_directory(&root, ROUTE_ROOT_MODE, "route root")?;
    let generations = open_at_directory(&root, &cstring(GENERATIONS_DIRECTORY)?)?;
    validate_directory(
        &generations,
        GENERATIONS_MODE,
        "route generations directory",
    )?;
    ensure_same_filesystem(&root, &generations)?;
    let observed = observe_selector_target(&generations, prior.target().to_owned())?;
    if &observed != prior {
        return Err(invalid_state(
            "recorded prior selector directory identity changed",
        ));
    }
    let generation_name = selector_generation_name(prior.target())?;
    let directory = open_at_directory(&generations, &cstring(generation_name)?)?;
    validate_directory(&directory, SEALED_MODE, "prior route generation")?;
    Ok(directory)
}

/// Read the exact prior identity without narrowing route-set authority to the
/// obsolete startup effect/digest pair. Only boot-live may lack an identity.
pub fn observe_prior_route_worker_identity(
    route_root: &Path,
    prior: &PriorSelector,
) -> io::Result<Option<crate::route_generation_fs::RunningRouteWorkerIdentity>> {
    use crate::route_generation_fs::{
        RELEASE_OVERLAY_GENERATION_FILE, ROUTE_SET_GENERATION_FILE, RunningRouteWorkerIdentity,
        parse_release_overlay_generation_config, parse_route_set_generation_config,
    };
    let directory = observed_prior_directory(route_root, prior)?;
    let mut observed = None;
    for name in [
        STARTUP_GATEWAY_GENERATION_FILE,
        ROUTE_SET_GENERATION_FILE,
        RELEASE_OVERLAY_GENERATION_FILE,
    ] {
        let file = match open_at_file(&directory, &cstring(name)?) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        validate_regular_file(&file, FILE_MODE, "prior generation identity")?;
        let bytes = read_bounded(file, MAX_ROUTE_BYTES)?;
        let identity = match name {
            STARTUP_GATEWAY_GENERATION_FILE => {
                parse_gateway_generation_config(&bytes).map(RunningRouteWorkerIdentity::Startup)
            }
            ROUTE_SET_GENERATION_FILE => {
                parse_route_set_generation_config(&bytes).map(RunningRouteWorkerIdentity::RouteSet)
            }
            _ => parse_release_overlay_generation_config(&bytes)
                .map(RunningRouteWorkerIdentity::ReleaseOverlay),
        }
        .map_err(|error| io::Error::other(error.0))?;
        if observed.replace(identity).is_some() {
            return Err(invalid_state(
                "prior generation has conflicting identity files",
            ));
        }
    }
    if observed.is_none() && prior.target() != "generations/boot-live" {
        return Err(invalid_state("prior generation identity is missing"));
    }
    Ok(observed)
}

/// Dispose an exact candidate whose database phase proves that selector
/// publication was never authorized. This deliberately accepts both the
/// private staging mode and the sealed mode: a crash may occur after the
/// identity file and mode transition but before the database seal commits.
/// No digest or count is guessed, and a publication marker always makes the
/// candidate ineligible for this cleanup path.
pub fn dispose_exact_unpublished_candidate(
    route_root: &Path,
    publication_id: Uuid,
) -> io::Result<()> {
    let root = open_directory(route_root)?;
    validate_directory(&root, ROUTE_ROOT_MODE, "route root")?;
    let generations = open_at_directory(&root, &cstring(GENERATIONS_DIRECTORY)?)?;
    validate_directory(
        &generations,
        GENERATIONS_MODE,
        "route generations directory",
    )?;
    ensure_same_filesystem(&root, &generations)?;

    let name = StartupGenerationName::for_publication(publication_id);
    let directory = open_at_directory(&generations, &cstring(name.as_str())?)?;
    ensure_same_filesystem(&generations, &directory)?;
    let mode = directory.metadata()?.mode() & 0o7777;
    if mode != STAGING_MODE && mode != SEALED_MODE {
        return Err(invalid_state(
            "unpublished startup generation has an unsafe mode",
        ));
    }
    validate_directory(&directory, mode, "unpublished startup generation")?;

    let candidate_target = name.selector_target();
    match read_link_at(&root, &cstring(CURRENT_SELECTOR)?) {
        Ok(target) if target == candidate_target => {
            return Err(invalid_state(
                "selected startup generation is not disposable",
            ));
        }
        Ok(target) => validate_selector_target(&target)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let entries = inspect_generation_entries(&directory, true, false)?;
    if entries.publication_marker_present {
        return Err(invalid_state(
            "publication-started generation is not disposable",
        ));
    }
    dispose_generation_entries(&directory, true)?;
    if inspect_generation_entries(&directory, false, false)?.route_count != 0 {
        return Err(invalid_state("startup generation disposal was incomplete"));
    }
    directory.sync_all()?;
    validate_directory(&directory, mode, "unpublished startup generation")?;
    unlink_at(&generations, &cstring(name.as_str())?, true)?;
    generations.sync_all()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StartupRouteSealEvidence {
    pub workshop_id: Uuid,
    pub projection_generation: i64,
    pub projection_digest: String,
    pub disposition: String,
    pub action: String,
    pub rendered_digest: String,
}

#[derive(Debug)]
pub struct Staging;

#[derive(Debug)]
pub struct Sealed {
    evidence: SealedStartupGeneration,
}

#[derive(Debug)]
pub struct PublicationStarted {
    evidence: SealedStartupGeneration,
}

#[derive(Clone, Debug)]
pub struct SealedStartupGeneration {
    pub name: StartupGenerationName,
    pub identity: GatewayGenerationIdentity,
    pub route_count: usize,
    pub sealed_digest: String,
    present_route_count: usize,
}

impl SealedStartupGeneration {
    pub fn present_route_count(&self) -> usize {
        self.present_route_count
    }
}

pub struct StartupGenerationSealer<'a> {
    generation: &'a mut StartupGeneration<Staging>,
    hasher: Sha256,
    previous_workshop: Option<Uuid>,
    route_count: usize,
    present_route_count: usize,
}

pub struct StartupSealPlan {
    sealed_digest: String,
    route_count: usize,
    present_route_count: usize,
}

/// Startup-generation handle whose state transition capability is private.
///
/// ```compile_fail
/// use control_driver::startup_generation_fs::{Sealed, Staging, StartupGeneration};
/// fn reopen(sealed: StartupGeneration<Sealed>) -> StartupGeneration<Staging> {
///     let StartupGeneration { core, .. } = sealed;
///     StartupGeneration { core, state: Staging }
/// }
/// ```
#[derive(Debug)]
pub struct StartupGeneration<State> {
    core: StartupGenerationCore,
    state: State,
}

pub type StartupGenerationDirectory = StartupGeneration<Staging>;

#[derive(Debug)]
pub struct UnpublishedGeneration {
    generation: StartupGenerationCore,
    identity_allowed: bool,
    expected_mode: u32,
}

#[derive(Debug)]
pub enum RecoveryRequired {
    InspectionAmbiguous {
        _generation: StartupGenerationCore,
    },
    Sealed {
        generation: StartupGenerationCore,
        evidence: SealedStartupGeneration,
    },
    PublicationStarted {
        _generation: StartupGenerationCore,
        _evidence: SealedStartupGeneration,
    },
}

#[derive(Debug)]
pub struct SealFailure {
    pub error: io::Error,
    pub outcome: SealFailureOutcome,
}

#[derive(Debug)]
pub enum SealFailureOutcome {
    Unpublished(Box<UnpublishedGeneration>),
    RecoveryRequired(Box<RecoveryRequired>),
}

#[derive(Debug)]
pub struct PublicationFailure {
    pub error: io::Error,
    pub recovery: Box<RecoveryRequired>,
}

#[derive(Debug)]
pub struct StartupGenerationCore {
    root_path: PathBuf,
    root: File,
    generations: File,
    directory: File,
    directory_dev: u64,
    directory_ino: u64,
    publication_id: Uuid,
    effect_run_id: Uuid,
    name: StartupGenerationName,
}

impl<State> std::ops::Deref for StartupGeneration<State> {
    type Target = StartupGenerationCore;

    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl<State> StartupGeneration<State> {
    #[cfg(test)]
    fn path(&self) -> PathBuf {
        self.root_path
            .join(GENERATIONS_DIRECTORY)
            .join(self.name.as_str())
    }
}

impl StartupGeneration<Staging> {
    /// Create a fresh, private staging directory. Existing names are never
    /// reused because they may be evidence from an interrupted effect run.
    pub fn create(
        route_root: &Path,
        publication_id: Uuid,
        effect_run_id: Uuid,
    ) -> io::Result<Self> {
        let root = open_directory(route_root)?;
        validate_directory(&root, ROUTE_ROOT_MODE, "route root")?;
        let generations_name = cstring(GENERATIONS_DIRECTORY)?;
        let generations_created = match mkdir_at(&root, &generations_name, GENERATIONS_MODE) {
            Ok(()) => {
                root.sync_all()?;
                true
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
            Err(error) => return Err(error),
        };
        let generations = open_at_directory(&root, &generations_name)?;
        if generations_created {
            generations.set_permissions(std::fs::Permissions::from_mode(GENERATIONS_MODE))?;
            generations.sync_all()?;
        }
        validate_directory(
            &generations,
            GENERATIONS_MODE,
            "route generations directory",
        )?;
        ensure_same_filesystem(&root, &generations)?;

        let name = StartupGenerationName::for_publication(publication_id);
        let generation_name = cstring(name.as_str())?;
        mkdir_at(&generations, &generation_name, STAGING_MODE)?;
        generations.sync_all()?;
        let directory = open_at_directory(&generations, &generation_name)?;
        validate_directory(&directory, STAGING_MODE, "startup staging directory")?;
        ensure_same_filesystem(&generations, &directory)?;
        let metadata = directory.metadata()?;

        let generation = Self {
            core: StartupGenerationCore {
                root_path: route_root.to_owned(),
                root,
                generations,
                directory,
                directory_dev: metadata.dev(),
                directory_ino: metadata.ino(),
                publication_id,
                effect_run_id,
                name,
            },
            state: Staging,
        };
        generation.validate_named_directory(STAGING_MODE)?;
        generation.refuse_if_selected()?;
        Ok(generation)
    }

    pub fn open_existing_staging(
        route_root: &Path,
        publication_id: Uuid,
        effect_run_id: Uuid,
    ) -> io::Result<Self> {
        let core = StartupGenerationCore::open_existing(
            route_root,
            publication_id,
            effect_run_id,
            STAGING_MODE,
        )?;
        let generation = Self {
            core,
            state: Staging,
        };
        generation.refuse_if_selected()?;
        inspect_generation_entries(&generation.core.directory, false, false)?;
        Ok(generation)
    }

    /// Begin an O(1)-memory seal plan. Only a staging handle exposes this API.
    pub fn begin_seal(&mut self) -> io::Result<StartupGenerationSealer<'_>> {
        self.validate_named_directory(STAGING_MODE)?;
        let mut hasher = Sha256::new();
        hasher.update(b"mb-startup-route-generation-v1\0");
        Ok(StartupGenerationSealer {
            generation: self,
            hasher,
            previous_workshop: None,
            route_count: 0,
            present_route_count: 0,
        })
    }

    pub fn seal(self, plan: StartupSealPlan) -> Result<StartupGeneration<Sealed>, SealFailure> {
        let evidence = SealedStartupGeneration {
            name: self.name.clone(),
            identity: GatewayGenerationIdentity {
                effect_run_id: self.effect_run_id,
                sealed_digest: plan.sealed_digest.clone(),
            },
            route_count: plan.route_count,
            sealed_digest: plan.sealed_digest,
            present_route_count: plan.present_route_count,
        };
        match seal_core(&self.core, &evidence) {
            Ok(()) => Ok(StartupGeneration {
                core: self.core,
                state: Sealed { evidence },
            }),
            Err(error) => Err(classify_seal_failure(self.core, &evidence, error)),
        }
    }

    pub fn into_unpublished(self) -> Result<UnpublishedGeneration, Box<RecoveryRequired>> {
        classify_unpublished(self.core, false, STAGING_MODE)
    }
}

impl StartupGeneration<Sealed> {
    pub fn open_existing(
        route_root: &Path,
        publication_id: Uuid,
        effect_run_id: Uuid,
        sealed_digest: &str,
        route_count: usize,
        present_route_count: usize,
    ) -> io::Result<Self> {
        let core = StartupGenerationCore::open_existing(
            route_root,
            publication_id,
            effect_run_id,
            SEALED_MODE,
        )?;
        let evidence = sealed_evidence(&core, sealed_digest, route_count, present_route_count)?;
        verify_sealed_core(&core, &evidence, false)?;
        Ok(Self {
            core,
            state: Sealed { evidence },
        })
    }

    pub fn evidence(&self) -> &SealedStartupGeneration {
        &self.state.evidence
    }

    pub fn present_route_count(&self) -> usize {
        self.state.evidence.present_route_count
    }

    pub fn into_unpublished(self) -> Result<UnpublishedGeneration, Box<RecoveryRequired>> {
        classify_unpublished(self.core, true, SEALED_MODE)
    }

    pub fn into_recovery_required(self) -> RecoveryRequired {
        RecoveryRequired::Sealed {
            generation: self.core,
            evidence: self.state.evidence,
        }
    }

    pub fn publish(
        self,
        expected_prior: &PriorSelector,
    ) -> Result<(StartupGeneration<PublicationStarted>, PriorSelector), PublicationFailure> {
        self.publish_with_pre_exchange(expected_prior, || Ok(()))
    }

    fn publish_with_pre_exchange(
        self,
        expected_prior: &PriorSelector,
        before_exchange: impl FnOnce() -> io::Result<()>,
    ) -> Result<(StartupGeneration<PublicationStarted>, PriorSelector), PublicationFailure> {
        let evidence = self.state.evidence;
        let generation = StartupGeneration {
            core: self.core,
            state: PublicationStarted { evidence },
        };
        match generation.publish_started(expected_prior, before_exchange) {
            Ok(prior) => Ok((generation, prior)),
            Err(error) => Err(PublicationFailure {
                error,
                recovery: Box::new(RecoveryRequired::PublicationStarted {
                    _generation: generation.core,
                    _evidence: generation.state.evidence,
                }),
            }),
        }
    }
}

impl StartupGeneration<PublicationStarted> {
    pub fn open_existing(
        route_root: &Path,
        publication_id: Uuid,
        effect_run_id: Uuid,
        sealed_digest: &str,
        route_count: usize,
        present_route_count: usize,
    ) -> io::Result<Self> {
        let core = StartupGenerationCore::open_existing(
            route_root,
            publication_id,
            effect_run_id,
            SEALED_MODE,
        )?;
        let evidence = sealed_evidence(&core, sealed_digest, route_count, present_route_count)?;
        verify_sealed_core(&core, &evidence, true)?;
        Ok(Self {
            core,
            state: PublicationStarted { evidence },
        })
    }

    pub fn evidence(&self) -> &SealedStartupGeneration {
        &self.state.evidence
    }

    fn publish_started(
        &self,
        expected_prior: &PriorSelector,
        before_exchange: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<PriorSelector> {
        self.validate_named_directory(SEALED_MODE)?;
        verify_sealed_core(&self.core, &self.state.evidence, false)?;
        let candidate_target = self.name.selector_target();
        let observed_before = observe_selector_from_handles(&self.root, &self.generations)?;
        if &observed_before != expected_prior {
            return Err(invalid_state(
                "current selector differs from the recorded prior selector",
            ));
        }
        self.install_publication_marker()?;
        before_exchange()?;
        let exchange_name = format!(".current-prior-{}", self.publication_id);
        let exchange = cstring(&exchange_name)?;
        let current = cstring(CURRENT_SELECTOR)?;
        let target = cstring(&candidate_target)?;
        symlink_at(&target, &self.root, &exchange)?;
        if let Err(error) = self.root.sync_all() {
            let _ = unlink_at(&self.root, &exchange, false);
            return Err(error);
        }
        if let Err(error) = rename_exchange(&self.root, &exchange, &current) {
            let _ = unlink_at(&self.root, &exchange, false);
            return Err(error);
        }
        self.root.sync_all()?;
        let prior_target = read_link_at(&self.root, &exchange)?;
        let captured_prior = observe_selector_target(&self.generations, prior_target)?;
        if &captured_prior != expected_prior {
            return Err(invalid_state(
                "selector changed after prior observation and before publication",
            ));
        }
        self.observe_selected()?;
        unlink_at(&self.root, &exchange, false)?;
        self.root.sync_all()?;
        Ok(captured_prior)
    }
}

impl StartupGeneration<Staging> {
    /// Write one immutable pre-publication route. The direct-child filename is
    /// derived solely from the workshop UUID and is opened create-only.
    pub fn write_route(
        &mut self,
        workshop_id: Uuid,
        projection_generation: i64,
        projection_digest: &str,
        contents: &[u8],
    ) -> io::Result<StartupRouteSealEvidence> {
        self.validate_named_directory(STAGING_MODE)?;
        validate_digest(projection_digest, "projection digest")?;
        if projection_generation <= 0 {
            return Err(invalid_input("projection generation must be positive"));
        }
        validate_route_bytes(contents)?;

        let file_name = format!("{workshop_id}.conf");
        let name = cstring(&file_name)?;
        let mut file = create_at_file(&self.directory, &name, FILE_MODE)?;
        let result = (|| {
            file.write_all(contents)?;
            file.sync_all()?;
            file.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))?;
            validate_regular_file(&file, FILE_MODE, "staged route")?;
            self.directory.sync_all()
        })();
        if let Err(error) = result {
            let _ = unlink_at(&self.directory, &name, false);
            return Err(error);
        }

        Ok(present_evidence(
            workshop_id,
            projection_generation,
            projection_digest,
            contents,
        ))
    }

    /// Record a reserved workshop whose canonical candidate is file absence.
    /// It participates in the sealed set with the SHA-256 digest of empty bytes
    /// but deliberately creates no filesystem child.
    pub fn record_absent(
        &mut self,
        workshop_id: Uuid,
        projection_generation: i64,
        projection_digest: &str,
    ) -> io::Result<StartupRouteSealEvidence> {
        self.validate_named_directory(STAGING_MODE)?;
        validate_digest(projection_digest, "projection digest")?;
        if projection_generation <= 0 {
            return Err(invalid_input("projection generation must be positive"));
        }
        let evidence = StartupRouteSealEvidence {
            workshop_id,
            projection_generation,
            projection_digest: projection_digest.to_owned(),
            disposition: "absent".to_owned(),
            action: "remove-absent".to_owned(),
            rendered_digest: digest_bytes(&[]),
        };
        Ok(evidence)
    }
}

fn seal_core(core: &StartupGenerationCore, evidence: &SealedStartupGeneration) -> io::Result<()> {
    let present_route_count = evidence.present_route_count;
    let self_ = core;
    let entries = inspect_generation_entries(&self_.directory, false, false)?;
    if entries.route_count != present_route_count || entries.identity_present {
        return Err(invalid_state(
            "startup staging directory does not match streamed evidence",
        ));
    }
    let snippet =
        gateway_generation_config(&evidence.identity).map_err(|error| io::Error::other(error.0))?;
    validate_route_bytes(snippet.as_bytes())?;
    let identity_name = cstring(STARTUP_GATEWAY_GENERATION_FILE)?;
    let mut file = create_at_file(&self_.directory, &identity_name, FILE_MODE)?;
    let result = (|| {
        file.write_all(snippet.as_bytes())?;
        file.sync_all()?;
        file.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))?;
        validate_regular_file(&file, FILE_MODE, "generation identity")?;
        self_.directory.sync_all()
    })();
    if let Err(error) = result {
        let _ = unlink_at(&self_.directory, &identity_name, false);
        return Err(error);
    }

    let entries = inspect_generation_entries(&self_.directory, true, false)?;
    if entries.route_count != present_route_count
        || !entries.identity_present
        || entries.publication_marker_present
    {
        return Err(invalid_state("startup generation changed while sealing"));
    }
    self_.verify_identity_bytes(snippet.as_bytes())?;
    self_
        .directory
        .set_permissions(std::fs::Permissions::from_mode(SEALED_MODE))?;
    validate_directory(&self_.directory, SEALED_MODE, "sealed startup generation")?;
    self_.directory.sync_all()?;
    self_.generations.sync_all()?;
    self_.validate_named_directory(SEALED_MODE)?;

    Ok(())
}

impl StartupGeneration<PublicationStarted> {
    /// Atomically exchange `current` with a deterministic candidate symlink.
    /// After the exchange, the same staging name contains the selector that was
    /// current at the instant of publication; that is the authoritative prior
    /// selector captured for reconciliation.
    /// Observe both the exact selector target and the exact sealed bytes. A
    /// second selector read closes the observation window against replacement.
    pub fn observe_selected(&self) -> io::Result<&SealedStartupGeneration> {
        let expected = self.name.selector_target();
        validate_current_selector(&self.root, &expected)?;
        self.validate_named_directory(SEALED_MODE)?;
        self.verify_sealed_bytes()?;
        validate_current_selector(&self.root, &expected)?;
        Ok(&self.state.evidence)
    }

    /// Restore a database-recorded prior selector through the same atomic
    /// boundary. This never makes the candidate disposable: only higher-level
    /// reconciliation can establish whether Nginx ever loaded it.
    pub fn restore_prior(&mut self, prior: &PriorSelector) -> io::Result<()> {
        self.observe_selected()?;
        let observed_prior = observe_selector_target(&self.generations, prior.target().to_owned())?;
        if &observed_prior != prior {
            return Err(invalid_state(
                "recorded prior selector directory identity changed",
            ));
        }
        let exchange_name = format!(".current-restore-{}", self.publication_id);
        let exchange = cstring(&exchange_name)?;
        let current = cstring(CURRENT_SELECTOR)?;
        symlink_at(&cstring(prior.target())?, &self.root, &exchange)?;
        if let Err(error) = self.root.sync_all() {
            let _ = unlink_at(&self.root, &exchange, false);
            return Err(error);
        }
        if let Err(error) = rename_exchange(&self.root, &exchange, &current) {
            let _ = unlink_at(&self.root, &exchange, false);
            return Err(error);
        }
        self.root.sync_all()?;
        let captured_candidate = read_link_at(&self.root, &exchange)?;
        if captured_candidate != self.name.selector_target() {
            return Err(invalid_state("selector changed before prior restoration"));
        }
        let restored = observe_selector_from_handles(&self.root, &self.generations)?;
        if &restored != prior {
            return Err(invalid_state(
                "restored selector does not match recorded prior",
            ));
        }
        unlink_at(&self.root, &exchange, false)?;
        self.root.sync_all()
    }
}

impl UnpublishedGeneration {
    /// Dispose a candidate only after exact inspection proved that neither the
    /// selector nor the publication marker crossed a durable boundary.
    pub fn dispose(self) -> io::Result<()> {
        self.generation.refuse_if_selected()?;
        self.generation
            .validate_named_directory(self.expected_mode)?;
        inspect_generation_entries(&self.generation.directory, self.identity_allowed, false)?;
        dispose_generation_entries(&self.generation.directory, self.identity_allowed)?;
        if inspect_generation_entries(&self.generation.directory, false, false)?.route_count != 0 {
            return Err(invalid_state("startup generation disposal was incomplete"));
        }
        self.generation.directory.sync_all()?;
        self.generation
            .validate_named_directory(self.expected_mode)?;
        unlink_at(
            &self.generation.generations,
            &cstring(self.generation.name.as_str())?,
            true,
        )?;
        self.generation.generations.sync_all()
    }
}

impl RecoveryRequired {
    /// Reconciliation may dispose only after the database phase, selector,
    /// running gateway, marker absence, directory identity, and seal evidence
    /// have all been checked by the caller.
    pub fn dispose_after_reconciliation(self) -> io::Result<()> {
        let RecoveryRequired::Sealed {
            generation,
            evidence,
        } = self
        else {
            return Err(invalid_state(
                "only reconciled sealed startup evidence may be disposed",
            ));
        };
        verify_sealed_core(&generation, &evidence, false)?;
        classify_unpublished(generation, true, SEALED_MODE)
            .map_err(|_| invalid_state("startup generation still requires recovery"))?
            .dispose()
    }
}

impl StartupGenerationCore {
    fn open_existing(
        route_root: &Path,
        publication_id: Uuid,
        effect_run_id: Uuid,
        mode: u32,
    ) -> io::Result<Self> {
        let root = open_directory(route_root)?;
        validate_directory(&root, ROUTE_ROOT_MODE, "route root")?;
        let generations = open_at_directory(&root, &cstring(GENERATIONS_DIRECTORY)?)?;
        validate_directory(
            &generations,
            GENERATIONS_MODE,
            "route generations directory",
        )?;
        ensure_same_filesystem(&root, &generations)?;
        let name = StartupGenerationName::for_publication(publication_id);
        let directory = open_at_directory(&generations, &cstring(name.as_str())?)?;
        validate_directory(&directory, mode, "startup generation")?;
        ensure_same_filesystem(&generations, &directory)?;
        let metadata = directory.metadata()?;
        Ok(Self {
            root_path: route_root.to_owned(),
            root,
            generations,
            directory,
            directory_dev: metadata.dev(),
            directory_ino: metadata.ino(),
            publication_id,
            effect_run_id,
            name,
        })
    }

    fn refuse_if_selected(&self) -> io::Result<()> {
        match read_link_at(&self.root, &cstring(CURRENT_SELECTOR)?) {
            Ok(target) if target == self.name.selector_target() => Err(invalid_state(
                "selected startup generation is not disposable",
            )),
            Ok(target) => validate_selector_target(&target),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn validate_named_directory(&self, mode: u32) -> io::Result<()> {
        validate_directory(&self.directory, mode, "startup generation")?;
        let named = open_at_directory(&self.generations, &cstring(self.name.as_str())?)?;
        validate_directory(&named, mode, "named startup generation")?;
        let metadata = named.metadata()?;
        if metadata.dev() != self.directory_dev || metadata.ino() != self.directory_ino {
            return Err(invalid_state("startup generation path identity changed"));
        }
        Ok(())
    }

    fn verify_identity_bytes(&self, expected_snippet: &[u8]) -> io::Result<()> {
        let file = open_at_file(&self.directory, &cstring(STARTUP_GATEWAY_GENERATION_FILE)?)?;
        validate_regular_file(&file, FILE_MODE, "generation identity")?;
        if read_bounded(file, MAX_ROUTE_BYTES)? != expected_snippet {
            return Err(invalid_state("generation identity bytes changed"));
        }
        Ok(())
    }
}

impl StartupGeneration<PublicationStarted> {
    fn publication_marker_bytes(&self) -> io::Result<Vec<u8>> {
        let sealed = &self.state.evidence;
        Ok(format!(
            "protocol=1\neffect_run_id={}\nsealed_digest={}\n",
            self.publication_id, sealed.sealed_digest
        )
        .into_bytes())
    }

    fn install_publication_marker(&self) -> io::Result<()> {
        let bytes = self.publication_marker_bytes()?;
        let name = cstring(PUBLICATION_MARKER_FILE)?;
        let mut file = create_at_file(&self.directory, &name, FILE_MODE)?;
        let result = (|| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            file.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))?;
            validate_regular_file(&file, FILE_MODE, "startup publication marker")?;
            self.directory.sync_all()
        })();
        if let Err(error) = result {
            let _ = unlink_at(&self.directory, &name, false);
            return Err(error);
        }
        Ok(())
    }

    fn verify_publication_marker(&self) -> io::Result<()> {
        let file = open_at_file(&self.directory, &cstring(PUBLICATION_MARKER_FILE)?)?;
        validate_regular_file(&file, FILE_MODE, "startup publication marker")?;
        if read_bounded(file, MAX_ROUTE_BYTES)? != self.publication_marker_bytes()? {
            return Err(invalid_state("startup publication marker bytes changed"));
        }
        Ok(())
    }

    fn verify_sealed_bytes(&self) -> io::Result<()> {
        let sealed = &self.state.evidence;
        let snippet = gateway_generation_config(&sealed.identity)
            .map_err(|error| io::Error::other(error.0))?;
        self.verify_identity_bytes(snippet.as_bytes())?;
        let publication_started = true;
        let entries = inspect_generation_entries(&self.directory, true, true)?;
        if entries.route_count != sealed.present_route_count
            || !entries.identity_present
            || entries.publication_marker_present != publication_started
        {
            return Err(invalid_state(
                "sealed startup generation membership changed",
            ));
        }
        if publication_started {
            self.verify_publication_marker()?;
        }
        Ok(())
    }
}

impl<'a> StartupGenerationSealer<'a> {
    /// Stage one present candidate and immediately fold its exact evidence into
    /// the streaming seal. An interrupted prior attempt is reusable only when
    /// the existing direct-child file passes every safety check and has exactly
    /// the same bytes; a conflicting or substituted entry fails closed.
    pub fn stage_present(
        &mut self,
        workshop_id: Uuid,
        projection_generation: i64,
        projection_digest: &str,
        contents: &[u8],
    ) -> io::Result<StartupRouteSealEvidence> {
        self.validate_next(workshop_id)?;
        let evidence = match self.generation.write_route(
            workshop_id,
            projection_generation,
            projection_digest,
            contents,
        ) {
            Ok(evidence) => evidence,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                validate_digest(projection_digest, "projection digest")?;
                if projection_generation <= 0 {
                    return Err(invalid_input("projection generation must be positive"));
                }
                validate_route_bytes(contents)?;
                present_evidence(
                    workshop_id,
                    projection_generation,
                    projection_digest,
                    contents,
                )
            }
            Err(error) => return Err(error),
        };
        self.record(&evidence)?;
        Ok(evidence)
    }

    /// Record an absent candidate and immediately fold its canonical empty-byte
    /// evidence into the streaming seal without creating a filesystem child.
    pub fn stage_absent(
        &mut self,
        workshop_id: Uuid,
        projection_generation: i64,
        projection_digest: &str,
    ) -> io::Result<StartupRouteSealEvidence> {
        self.validate_next(workshop_id)?;
        let evidence =
            self.generation
                .record_absent(workshop_id, projection_generation, projection_digest)?;
        self.record(&evidence)?;
        Ok(evidence)
    }

    /// Verify one exact staged row and add it to the deterministic seal. Calls
    /// must follow the database keyset order; duplicate or descending UUIDs are
    /// rejected without retaining earlier rows.
    pub fn record(&mut self, evidence: &StartupRouteSealEvidence) -> io::Result<()> {
        validate_evidence(evidence)?;
        self.validate_next(evidence.workshop_id)?;
        let file_name = cstring(format!("{}.conf", evidence.workshop_id))?;
        match (evidence.disposition.as_str(), evidence.action.as_str()) {
            ("present", "render") => {
                let file = open_at_file(&self.generation.directory, &file_name)?;
                validate_regular_file(&file, FILE_MODE, "staged route")?;
                let bytes = read_bounded(file, MAX_ROUTE_BYTES)?;
                validate_route_bytes(&bytes)?;
                if digest_bytes(&bytes) != evidence.rendered_digest {
                    return Err(invalid_state(
                        "staged route bytes differ from candidate evidence",
                    ));
                }
                self.present_route_count = self
                    .present_route_count
                    .checked_add(1)
                    .ok_or_else(|| invalid_input("startup route count overflowed"))?;
            }
            ("absent", "remove-absent") => {
                if evidence.rendered_digest != digest_bytes(&[]) {
                    return Err(invalid_input(
                        "absent startup route must use the canonical empty digest",
                    ));
                }
                match open_at_file(&self.generation.directory, &file_name) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Ok(_) => return Err(invalid_state("absent startup route has staged bytes")),
                    Err(error) => return Err(error),
                }
            }
            _ => return Err(invalid_input("startup route disposition/action is invalid")),
        }

        self.hasher.update(evidence.workshop_id.as_bytes());
        self.hasher
            .update(evidence.projection_generation.to_be_bytes());
        update_digest_field(&mut self.hasher, evidence.projection_digest.as_bytes())?;
        update_digest_field(&mut self.hasher, evidence.disposition.as_bytes())?;
        update_digest_field(&mut self.hasher, evidence.action.as_bytes())?;
        update_digest_field(&mut self.hasher, evidence.rendered_digest.as_bytes())?;
        self.previous_workshop = Some(evidence.workshop_id);
        self.route_count = self
            .route_count
            .checked_add(1)
            .ok_or_else(|| invalid_input("startup route count overflowed"))?;
        Ok(())
    }

    fn validate_next(&self, workshop_id: Uuid) -> io::Result<()> {
        if self
            .previous_workshop
            .is_some_and(|previous| previous >= workshop_id)
        {
            return Err(invalid_input(
                "startup seal evidence must be strictly workshop ordered",
            ));
        }
        Ok(())
    }

    pub fn finish(self) -> StartupSealPlan {
        StartupSealPlan {
            sealed_digest: format!("sha256:{:x}", self.hasher.finalize()),
            route_count: self.route_count,
            present_route_count: self.present_route_count,
        }
    }
}

fn sealed_evidence(
    core: &StartupGenerationCore,
    sealed_digest: &str,
    route_count: usize,
    present_route_count: usize,
) -> io::Result<SealedStartupGeneration> {
    validate_digest(sealed_digest, "startup sealed digest")?;
    if present_route_count > route_count {
        return Err(invalid_input(
            "present startup route count exceeds total route count",
        ));
    }
    Ok(SealedStartupGeneration {
        name: core.name.clone(),
        identity: GatewayGenerationIdentity {
            effect_run_id: core.effect_run_id,
            sealed_digest: sealed_digest.to_owned(),
        },
        route_count,
        sealed_digest: sealed_digest.to_owned(),
        present_route_count,
    })
}

fn verify_sealed_core(
    core: &StartupGenerationCore,
    sealed: &SealedStartupGeneration,
    publication_started: bool,
) -> io::Result<()> {
    let snippet =
        gateway_generation_config(&sealed.identity).map_err(|error| io::Error::other(error.0))?;
    core.verify_identity_bytes(snippet.as_bytes())?;
    let entries = inspect_generation_entries(&core.directory, true, publication_started)?;
    if entries.route_count != sealed.present_route_count
        || !entries.identity_present
        || entries.publication_marker_present != publication_started
    {
        return Err(invalid_state(
            "sealed startup generation membership changed",
        ));
    }
    if publication_started {
        let file = open_at_file(&core.directory, &cstring(PUBLICATION_MARKER_FILE)?)?;
        validate_regular_file(&file, FILE_MODE, "startup publication marker")?;
        let expected = format!(
            "protocol=1\neffect_run_id={}\nsealed_digest={}\n",
            core.effect_run_id, sealed.sealed_digest
        );
        if read_bounded(file, MAX_ROUTE_BYTES)? != expected.as_bytes() {
            return Err(invalid_state("startup publication marker bytes changed"));
        }
    }
    Ok(())
}

fn classify_unpublished(
    core: StartupGenerationCore,
    identity_allowed: bool,
    expected_mode: u32,
) -> Result<UnpublishedGeneration, Box<RecoveryRequired>> {
    let safe = core.refuse_if_selected().and_then(|()| {
        core.validate_named_directory(expected_mode)?;
        inspect_generation_entries(&core.directory, identity_allowed, false)?;
        Ok(())
    });
    match safe {
        Ok(()) => Ok(UnpublishedGeneration {
            generation: core,
            identity_allowed,
            expected_mode,
        }),
        Err(_) => Err(Box::new(RecoveryRequired::InspectionAmbiguous {
            _generation: core,
        })),
    }
}

fn classify_seal_failure(
    core: StartupGenerationCore,
    evidence: &SealedStartupGeneration,
    error: io::Error,
) -> SealFailure {
    let mode = core
        .directory
        .metadata()
        .map(|metadata| metadata.mode() & 0o777)
        .unwrap_or(0);
    let exact = if mode == SEALED_MODE {
        verify_sealed_core(&core, evidence, false)
    } else if mode == STAGING_MODE {
        let entries = inspect_generation_entries(&core.directory, true, false);
        entries.and_then(|entries| {
            if entries.identity_present {
                let snippet = gateway_generation_config(&evidence.identity)
                    .map_err(|error| io::Error::other(error.0))?;
                core.verify_identity_bytes(snippet.as_bytes())?;
            }
            Ok(())
        })
    } else {
        Err(invalid_state(
            "startup generation mode is ambiguous after seal failure",
        ))
    };
    let outcome = if exact.is_ok() {
        match classify_unpublished(core, true, mode) {
            Ok(candidate) => SealFailureOutcome::Unpublished(Box::new(candidate)),
            Err(recovery) => SealFailureOutcome::RecoveryRequired(recovery),
        }
    } else {
        SealFailureOutcome::RecoveryRequired(Box::new(RecoveryRequired::InspectionAmbiguous {
            _generation: core,
        }))
    };
    SealFailure { error, outcome }
}

fn present_evidence(
    workshop_id: Uuid,
    projection_generation: i64,
    projection_digest: &str,
    contents: &[u8],
) -> StartupRouteSealEvidence {
    StartupRouteSealEvidence {
        workshop_id,
        projection_generation,
        projection_digest: projection_digest.to_owned(),
        disposition: "present".to_owned(),
        action: "render".to_owned(),
        rendered_digest: digest_bytes(contents),
    }
}

fn validate_evidence(evidence: &StartupRouteSealEvidence) -> io::Result<()> {
    if evidence.projection_generation <= 0 {
        return Err(invalid_input("projection generation must be positive"));
    }
    validate_digest(&evidence.projection_digest, "projection digest")?;
    validate_digest(&evidence.rendered_digest, "rendered digest")
}

fn update_digest_field(hasher: &mut Sha256, value: &[u8]) -> io::Result<()> {
    let length = u32::try_from(value.len())
        .map_err(|_| invalid_input("startup seal field exceeds its bound"))?;
    hasher.update(length.to_be_bytes());
    hasher.update(value);
    Ok(())
}

#[derive(Default)]
struct GenerationEntries {
    route_count: usize,
    identity_present: bool,
    publication_marker_present: bool,
}

fn inspect_generation_entries(
    directory: &File,
    identity_allowed: bool,
    publication_marker_allowed: bool,
) -> io::Result<GenerationEntries> {
    let mut result = GenerationEntries::default();
    visit_generation_entries(directory, |name| {
        let c_name = cstring(name)?;
        let file = open_at_file(directory, &c_name)?;
        validate_regular_file(&file, FILE_MODE, "startup generation child")?;
        if name == STARTUP_GATEWAY_GENERATION_FILE {
            if !identity_allowed || result.identity_present {
                return Err(invalid_state(
                    "startup generation has an unexpected identity file",
                ));
            }
            result.identity_present = true;
        } else if name == PUBLICATION_MARKER_FILE {
            if !publication_marker_allowed || result.publication_marker_present {
                return Err(invalid_state(
                    "startup generation has an unexpected publication marker",
                ));
            }
            result.publication_marker_present = true;
        } else if name
            .strip_suffix(".conf")
            .is_some_and(|stem| Uuid::parse_str(stem).is_ok())
        {
            result.route_count = result
                .route_count
                .checked_add(1)
                .ok_or_else(|| invalid_state("startup generation route count overflowed"))?;
        } else {
            return Err(invalid_state(
                "startup generation contains an unexpected entry",
            ));
        }
        Ok(())
    })?;
    Ok(result)
}

fn dispose_generation_entries(directory: &File, identity_allowed: bool) -> io::Result<()> {
    visit_generation_entries(directory, |name| {
        let valid = name
            .strip_suffix(".conf")
            .is_some_and(|stem| Uuid::parse_str(stem).is_ok())
            || (identity_allowed && name == STARTUP_GATEWAY_GENERATION_FILE);
        if !valid {
            return Err(invalid_state(
                "startup generation contains an unowned entry",
            ));
        }
        let c_name = cstring(name)?;
        let file = open_at_file(directory, &c_name)?;
        validate_regular_file(&file, FILE_MODE, "startup generation child")?;
        unlink_at(directory, &c_name, false)
    })
}

#[cfg(test)]
mod tests {
    use std::fs::{DirBuilder, hard_link};
    use std::marker::PhantomData;
    use std::os::unix::fs::{DirBuilderExt as _, symlink};

    use base64::Engine as _;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct GoldenFixture {
        route_count: usize,
        routes: Vec<GoldenRoute>,
        expected_digest: String,
    }

    #[derive(Deserialize)]
    struct GoldenRoute {
        workshop_id: Uuid,
        projection_generation: i64,
        projection_digest: String,
        disposition: String,
        rendered_bytes_base64: String,
        rendered_digest: String,
    }

    #[test]
    fn production_startup_digest_matches_independent_frozen_fixture() {
        let fixture: GoldenFixture = serde_json::from_str(include_str!(
            "../../../tests/fixtures/generation/startup-v1.json"
        ))
        .unwrap();
        assert_eq!(fixture.routes.len(), fixture.route_count);
        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let mut evidence = Vec::with_capacity(fixture.routes.len());
        for route in fixture.routes {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(route.rendered_bytes_base64)
                .unwrap();
            let row = match route.disposition.as_str() {
                "present" => generation
                    .write_route(
                        route.workshop_id,
                        route.projection_generation,
                        &route.projection_digest,
                        &bytes,
                    )
                    .unwrap(),
                "absent" => generation
                    .record_absent(
                        route.workshop_id,
                        route.projection_generation,
                        &route.projection_digest,
                    )
                    .unwrap(),
                value => panic!("unsupported fixture disposition: {value}"),
            };
            assert_eq!(row.rendered_digest, route.rendered_digest);
            evidence.push(row);
        }
        let sealed = seal_generation(generation, &evidence).unwrap();
        assert_eq!(sealed.evidence().sealed_digest, fixture.expected_digest);
    }

    trait HasStagingAuthority {}
    impl HasStagingAuthority for StartupGeneration<Staging> {}

    struct AuthorityProbe<T>(PhantomData<T>);
    trait AmbiguousWhenStaging<A> {
        fn probe() {}
    }
    impl<T> AmbiguousWhenStaging<()> for AuthorityProbe<T> {}
    impl<T: HasStagingAuthority> AmbiguousWhenStaging<u8> for AuthorityProbe<T> {}

    fn assert_no_staging_authority<T>() {
        let _ = <AuthorityProbe<T> as AmbiguousWhenStaging<_>>::probe;
    }

    #[test]
    fn sealed_and_publication_started_handles_have_no_staging_authority() {
        assert_no_staging_authority::<StartupGeneration<Sealed>>();
        assert_no_staging_authority::<StartupGeneration<PublicationStarted>>();
    }

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("mb-startup-generation-{}", Uuid::new_v4()));
            DirBuilder::new()
                .mode(ROUTE_ROOT_MODE)
                .create(&path)
                .unwrap();
            Self(path)
        }

        fn install_current(&self, name: &str) {
            std::fs::create_dir_all(self.0.join(GENERATIONS_DIRECTORY).join(name)).unwrap();
            std::fs::set_permissions(
                self.0.join(GENERATIONS_DIRECTORY).join(name),
                std::fs::Permissions::from_mode(SEALED_MODE),
            )
            .unwrap();
            symlink(
                format!("{GENERATIONS_DIRECTORY}/{name}"),
                self.0.join(CURRENT_SELECTOR),
            )
            .unwrap();
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn projection(marker: char) -> String {
        format!("sha256:{}", marker.to_string().repeat(64))
    }

    #[test]
    fn prior_observer_preserves_complete_route_set_authority_and_rejects_conflicts() {
        use crate::route_generation_fs::{
            ROUTE_SET_GENERATION_FILE, RouteSetGenerationIdentity, RunningRouteWorkerIdentity,
            route_set_generation_config,
        };
        let root = TestRoot::new();
        root.install_current("route-prior-startup");
        std::fs::set_permissions(
            root.0.join(GENERATIONS_DIRECTORY),
            std::fs::Permissions::from_mode(GENERATIONS_MODE),
        )
        .unwrap();
        let prior = observe_current_selector(&root.0).unwrap();
        assert!(observe_prior_route_worker_identity(&root.0, &prior).is_err());
        let identity = RouteSetGenerationIdentity::new_startup(
            Uuid::new_v4(),
            Uuid::new_v4(),
            77,
            projection('a'),
        )
        .unwrap();
        let directory = root.0.join(prior.target());
        let file = directory.join(ROUTE_SET_GENERATION_FILE);
        std::fs::write(&file, route_set_generation_config(&identity).unwrap()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(FILE_MODE)).unwrap();
        assert_eq!(
            observe_prior_route_worker_identity(&root.0, &prior).unwrap(),
            Some(RunningRouteWorkerIdentity::RouteSet(identity))
        );
        let old = GatewayGenerationIdentity {
            effect_run_id: Uuid::new_v4(),
            sealed_digest: projection('b'),
        };
        let file = directory.join(STARTUP_GATEWAY_GENERATION_FILE);
        std::fs::write(&file, gateway_generation_config(&old).unwrap()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(FILE_MODE)).unwrap();
        assert!(observe_prior_route_worker_identity(&root.0, &prior).is_err());
    }

    #[test]
    fn universal_prior_observer_accepts_only_boot_live_without_identity() {
        let root = TestRoot::new();
        root.install_current("boot-live");
        std::fs::set_permissions(
            root.0.join(GENERATIONS_DIRECTORY),
            std::fs::Permissions::from_mode(GENERATIONS_MODE),
        )
        .unwrap();
        let prior = observe_current_selector(&root.0).unwrap();
        assert_eq!(
            observe_prior_route_worker_identity(&root.0, &prior).unwrap(),
            None
        );
    }

    fn sorted_workshops() -> [Uuid; 2] {
        [
            Uuid::parse_str("10000000-0000-0000-0000-000000000001").unwrap(),
            Uuid::parse_str("20000000-0000-0000-0000-000000000002").unwrap(),
        ]
    }

    fn seal_generation(
        mut generation: StartupGenerationDirectory,
        evidence: &[StartupRouteSealEvidence],
    ) -> Result<StartupGeneration<Sealed>, String> {
        let mut sealer = generation.begin_seal().map_err(|error| error.to_string())?;
        for row in evidence {
            sealer.record(row).map_err(|error| error.to_string())?;
        }
        let plan = sealer.finish();
        generation
            .seal(plan)
            .map_err(|failure| failure.error.to_string())
    }

    #[test]
    fn stages_seals_publishes_and_captures_the_exact_prior_selector() {
        let root = TestRoot::new();
        let effect = Uuid::new_v4();
        let mut generation = StartupGenerationDirectory::create(&root.0, effect, effect).unwrap();
        root.install_current("boot-live");
        let expected_prior = observe_current_selector(&root.0).unwrap();
        assert_eq!(
            observe_prior_gateway_identity(&root.0, &expected_prior).unwrap(),
            None
        );
        let workshops = sorted_workshops();
        let first = generation
            .write_route(
                workshops[0],
                7,
                &projection('a'),
                b"server { return 204; }\n",
            )
            .unwrap();
        let second = generation
            .write_route(
                workshops[1],
                9,
                &projection('b'),
                b"server { return 404; }\n",
            )
            .unwrap();
        let generation = seal_generation(generation, &[first, second]).unwrap();
        let seal = generation.evidence().clone();
        assert_eq!(seal.route_count, 2);
        assert_eq!(seal.identity.effect_run_id, effect);
        assert_eq!(seal.identity.sealed_digest, seal.sealed_digest);

        let (generation, prior) = generation.publish(&expected_prior).unwrap();
        assert_eq!(prior.target(), "generations/boot-live");
        assert_eq!(
            std::fs::read_link(root.0.join(CURRENT_SELECTOR)).unwrap(),
            PathBuf::from(StartupGenerationName::for_publication(effect).selector_target())
        );
        assert_eq!(generation.observe_selected().unwrap().route_count, 2);
        let selected_candidate = observe_current_selector(&root.0).unwrap();
        assert_eq!(
            observe_prior_gateway_identity(&root.0, &selected_candidate)
                .unwrap()
                .unwrap(),
            seal.identity
        );
        drop(generation);

        let mut reopened = StartupGeneration::<PublicationStarted>::open_existing(
            &root.0,
            effect,
            effect,
            &seal.sealed_digest,
            seal.route_count,
            seal.present_route_count,
        )
        .unwrap();
        reopened.observe_selected().unwrap();
        reopened.restore_prior(&prior).unwrap();
        assert_eq!(
            std::fs::read_link(root.0.join(CURRENT_SELECTOR)).unwrap(),
            PathBuf::from("generations/boot-live")
        );
        drop(reopened);
    }

    #[test]
    fn interrupted_prepublication_generations_can_be_reopened_and_safely_disposed() {
        let root = TestRoot::new();
        let effect = Uuid::new_v4();
        let mut generation = StartupGenerationDirectory::create(&root.0, effect, effect).unwrap();
        let evidence = generation
            .write_route(
                sorted_workshops()[0],
                1,
                &projection('a'),
                b"server { return 204; }\n",
            )
            .unwrap();
        let generation = seal_generation(generation, &[evidence]).unwrap();
        let seal = generation.evidence().clone();
        drop(generation);
        let reopened = StartupGeneration::<Sealed>::open_existing(
            &root.0,
            effect,
            effect,
            &seal.sealed_digest,
            seal.route_count,
            seal.present_route_count,
        )
        .unwrap();
        reopened.into_unpublished().unwrap().dispose().unwrap();
        assert!(
            !root
                .0
                .join(GENERATIONS_DIRECTORY)
                .join(format!("startup-{effect}"))
                .exists()
        );

        let staging_effect = Uuid::new_v4();
        let staging =
            StartupGenerationDirectory::create(&root.0, staging_effect, staging_effect).unwrap();
        drop(staging);
        StartupGenerationDirectory::open_existing_staging(&root.0, staging_effect, staging_effect)
            .unwrap()
            .into_unpublished()
            .unwrap()
            .dispose()
            .unwrap();
    }

    #[test]
    fn local_seal_failure_returns_cleanup_only_after_exact_safe_inspection() {
        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        generation
            .write_route(
                sorted_workshops()[0],
                1,
                &projection('a'),
                b"server { return 204; }\n",
            )
            .unwrap();
        // The empty plan cannot seal a directory containing one staged route.
        let plan = generation.begin_seal().unwrap().finish();
        let failure = generation.seal(plan).unwrap_err();
        let SealFailureOutcome::Unpublished(candidate) = failure.outcome else {
            panic!("exact unselected staging bytes should remain cleanup-only");
        };
        candidate.dispose().unwrap();
    }

    #[test]
    fn local_seal_failure_with_a_publication_marker_requires_recovery() {
        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let plan = generation.begin_seal().unwrap().finish();
        let marker = generation.path().join(PUBLICATION_MARKER_FILE);
        std::fs::write(&marker, b"ambiguous marker").unwrap();
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(FILE_MODE)).unwrap();
        let failure = generation.seal(plan).unwrap_err();
        assert!(matches!(
            failure.outcome,
            SealFailureOutcome::RecoveryRequired(_)
        ));
    }

    #[test]
    fn database_staging_claim_can_dispose_a_filesystem_seal_without_guessing_its_seal() {
        let root = TestRoot::new();
        let effect = Uuid::new_v4();
        let mut generation = StartupGenerationDirectory::create(&root.0, effect, effect).unwrap();
        root.install_current("boot-live");
        let evidence = generation
            .write_route(
                sorted_workshops()[0],
                1,
                &projection('a'),
                b"server { return 204; }\n",
            )
            .unwrap();
        let generation = seal_generation(generation, &[evidence]).unwrap();
        drop(generation);

        dispose_exact_unpublished_candidate(&root.0, effect).unwrap();
        assert!(
            !root
                .0
                .join(GENERATIONS_DIRECTORY)
                .join(format!("startup-{effect}"))
                .exists()
        );
        assert_eq!(
            observe_current_selector(&root.0).unwrap().target(),
            "generations/boot-live"
        );
    }

    #[test]
    fn unpublished_candidate_absence_is_distinct_from_unsafe_present_evidence() {
        let root = TestRoot::new();
        let existing = Uuid::new_v4();
        let generation = StartupGenerationDirectory::create(&root.0, existing, existing).unwrap();
        root.install_current("boot-live");
        drop(generation);

        let missing = dispose_exact_unpublished_candidate(&root.0, Uuid::new_v4()).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);

        let unsafe_file = root
            .0
            .join(GENERATIONS_DIRECTORY)
            .join(StartupGenerationName::for_publication(existing).as_str())
            .join("foreign");
        std::fs::write(&unsafe_file, b"foreign").unwrap();
        std::fs::set_permissions(&unsafe_file, std::fs::Permissions::from_mode(FILE_MODE)).unwrap();
        let unsafe_present = dispose_exact_unpublished_candidate(&root.0, existing).unwrap_err();
        assert_ne!(unsafe_present.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn rejects_traversing_nested_absolute_and_symlinked_selectors() {
        for target in [
            "../outside",
            "generations/boot-live/nested",
            "/generations/boot-live",
            "generations/../outside",
        ] {
            let root = TestRoot::new();
            std::fs::create_dir_all(root.0.join(GENERATIONS_DIRECTORY)).unwrap();
            std::fs::set_permissions(
                root.0.join(GENERATIONS_DIRECTORY),
                std::fs::Permissions::from_mode(GENERATIONS_MODE),
            )
            .unwrap();
            symlink(target, root.0.join(CURRENT_SELECTOR)).unwrap();
            assert!(
                StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4())
                    .is_err()
            );
        }

        let root = TestRoot::new();
        let outside = TestRoot::new();
        symlink(&outside.0, root.0.join(GENERATIONS_DIRECTORY)).unwrap();
        assert!(
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).is_err()
        );
    }

    #[test]
    fn rejects_directory_replacement_and_changed_route_bytes() {
        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let workshop = sorted_workshops()[0];
        let evidence = generation
            .write_route(workshop, 1, &projection('c'), b"server { return 200; }\n")
            .unwrap();
        let route_path = generation.path().join(format!("{workshop}.conf"));
        std::fs::write(&route_path, b"server { return 500; }\n").unwrap();
        assert!(seal_generation(generation, std::slice::from_ref(&evidence)).is_err());

        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let original = generation.path();
        let displaced = original.with_extension("displaced");
        std::fs::rename(&original, &displaced).unwrap();
        DirBuilder::new()
            .mode(STAGING_MODE)
            .create(&original)
            .unwrap();
        assert!(
            generation
                .write_route(workshop, 1, &projection('d'), b"server { return 200; }\n")
                .is_err()
        );
    }

    #[test]
    fn seal_is_order_sensitive_and_binds_projection_and_rendered_evidence() {
        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let workshops = sorted_workshops();
        let first = generation
            .write_route(
                workshops[0],
                1,
                &projection('a'),
                b"server { return 201; }\n",
            )
            .unwrap();
        let second = generation
            .write_route(
                workshops[1],
                2,
                &projection('b'),
                b"server { return 202; }\n",
            )
            .unwrap();
        assert!(seal_generation(generation, &[second, first]).is_err());

        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let first = generation
            .write_route(
                workshops[0],
                1,
                &projection('a'),
                b"server { return 201; }\n",
            )
            .unwrap();
        let second = generation
            .write_route(
                workshops[1],
                2,
                &projection('b'),
                b"server { return 202; }\n",
            )
            .unwrap();
        let mut invalid_action = first;
        invalid_action.action = "remove-absent".to_owned();
        assert!(seal_generation(generation, &[invalid_action, second]).is_err());

        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let first = generation
            .write_route(
                workshops[0],
                1,
                &projection('a'),
                b"server { return 201; }\n",
            )
            .unwrap();
        let second = generation
            .write_route(
                workshops[1],
                2,
                &projection('b'),
                b"server { return 202; }\n",
            )
            .unwrap();
        let sealed = seal_generation(generation, &[first, second]).unwrap();
        let seal = sealed.evidence().clone();

        let root_same = TestRoot::new();
        let mut same_generation =
            StartupGenerationDirectory::create(&root_same.0, Uuid::new_v4(), Uuid::new_v4())
                .unwrap();
        let same_first = same_generation
            .write_route(
                workshops[0],
                1,
                &projection('a'),
                b"server { return 201; }\n",
            )
            .unwrap();
        let same_second = same_generation
            .write_route(
                workshops[1],
                2,
                &projection('b'),
                b"server { return 202; }\n",
            )
            .unwrap();
        let same = seal_generation(same_generation, &[same_first, same_second]).unwrap();
        assert_eq!(seal.sealed_digest, same.evidence().sealed_digest);

        let root_changed = TestRoot::new();
        let mut changed_generation =
            StartupGenerationDirectory::create(&root_changed.0, Uuid::new_v4(), Uuid::new_v4())
                .unwrap();
        let changed_first = changed_generation
            .write_route(
                workshops[0],
                1,
                &projection('e'),
                b"server { return 201; }\n",
            )
            .unwrap();
        let changed_second = changed_generation
            .write_route(
                workshops[1],
                2,
                &projection('b'),
                b"server { return 202; }\n",
            )
            .unwrap();
        let changed =
            seal_generation(changed_generation, &[changed_first, changed_second]).unwrap();
        assert_ne!(seal.sealed_digest, changed.evidence().sealed_digest);
    }

    #[test]
    fn absent_routes_participate_in_the_seal_without_creating_files() {
        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let workshops = sorted_workshops();
        let present = generation
            .write_route(
                workshops[0],
                1,
                &projection('a'),
                b"server { return 201; }\n",
            )
            .unwrap();
        let absent = generation
            .record_absent(workshops[1], 2, &projection('b'))
            .unwrap();
        assert_eq!(absent.rendered_digest, digest_bytes(&[]));
        let generation = seal_generation(generation, &[present, absent]).unwrap();
        assert_eq!(generation.evidence().route_count, 2);
        let entries = inspect_generation_entries(&generation.directory, true, false).unwrap();
        assert_eq!(entries.route_count, 1);
        assert!(entries.identity_present);
    }

    #[test]
    fn sealer_stages_in_one_pass_and_only_reuses_exact_interrupted_bytes() {
        let workshops = sorted_workshops();
        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        // Simulate a crash after the filesystem write but before candidate CAS.
        generation
            .write_route(
                workshops[0],
                1,
                &projection('a'),
                b"server { return 201; }\n",
            )
            .unwrap();
        let mut sealer = generation.begin_seal().unwrap();
        let present = sealer
            .stage_present(
                workshops[0],
                1,
                &projection('a'),
                b"server { return 201; }\n",
            )
            .unwrap();
        let absent = sealer
            .stage_absent(workshops[1], 2, &projection('b'))
            .unwrap();
        assert_eq!(
            (present.disposition.as_str(), present.action.as_str()),
            ("present", "render")
        );
        assert_eq!(
            (absent.disposition.as_str(), absent.action.as_str()),
            ("absent", "remove-absent")
        );
        let plan = sealer.finish();
        let generation = generation.seal(plan).unwrap();
        assert_eq!(generation.evidence().route_count, 2);

        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        generation
            .write_route(
                workshops[0],
                1,
                &projection('a'),
                b"server { return 201; }\n",
            )
            .unwrap();
        let mut sealer = generation.begin_seal().unwrap();
        assert!(
            sealer
                .stage_present(
                    workshops[0],
                    1,
                    &projection('a'),
                    b"server { return 500; }\n",
                )
                .is_err()
        );
    }

    #[test]
    fn rejects_symlink_hardlink_mode_and_unowned_disposal_entries() {
        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let workshop = sorted_workshops()[0];
        let evidence = generation
            .write_route(workshop, 1, &projection('f'), b"server { return 203; }\n")
            .unwrap();
        let route = generation.path().join(format!("{workshop}.conf"));
        hard_link(&route, generation.path().join("unexpected-link")).unwrap();
        assert!(seal_generation(generation, std::slice::from_ref(&evidence)).is_err());

        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let victim = root.0.join("victim");
        std::fs::write(&victim, b"server { return 204; }\n").unwrap();
        symlink(&victim, generation.path().join(format!("{workshop}.conf"))).unwrap();
        assert!(
            generation
                .write_route(workshop, 1, &projection('a'), b"server { return 204; }\n")
                .is_err()
        );

        let root = TestRoot::new();
        let generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        std::fs::set_permissions(generation.path(), std::fs::Permissions::from_mode(0o750))
            .unwrap();
        assert!(generation.into_unpublished().is_err());
    }

    #[test]
    fn bounded_create_only_writes_and_selector_races_fail_closed() {
        let root = TestRoot::new();
        let mut generation =
            StartupGenerationDirectory::create(&root.0, Uuid::new_v4(), Uuid::new_v4()).unwrap();
        let workshop = sorted_workshops()[0];
        let oversized = vec![b'x'; MAX_ROUTE_BYTES + 1];
        assert!(
            generation
                .write_route(workshop, 1, &projection('a'), &oversized)
                .is_err()
        );
        generation
            .write_route(workshop, 1, &projection('a'), b"server { return 204; }\n")
            .unwrap();
        assert!(
            generation
                .write_route(workshop, 1, &projection('a'), b"server { return 205; }\n")
                .is_err()
        );

        let root = TestRoot::new();
        let effect = Uuid::new_v4();
        let generation = StartupGenerationDirectory::create(&root.0, effect, effect).unwrap();
        root.install_current("boot-live");
        let expected_prior = observe_current_selector(&root.0).unwrap();
        let generation = seal_generation(generation, &[]).unwrap();
        std::fs::remove_file(root.0.join(CURRENT_SELECTOR)).unwrap();
        std::fs::write(root.0.join(CURRENT_SELECTOR), b"not a selector").unwrap();
        assert!(generation.publish(&expected_prior).is_err());

        let root = TestRoot::new();
        let effect = Uuid::new_v4();
        let generation = StartupGenerationDirectory::create(&root.0, effect, effect).unwrap();
        root.install_current("boot-live");
        std::fs::create_dir(root.0.join(GENERATIONS_DIRECTORY).join("raced-live")).unwrap();
        std::fs::set_permissions(
            root.0.join(GENERATIONS_DIRECTORY).join("raced-live"),
            std::fs::Permissions::from_mode(SEALED_MODE),
        )
        .unwrap();
        let expected_prior = observe_current_selector(&root.0).unwrap();
        let generation = seal_generation(generation, &[]).unwrap();
        let selector = root.0.join(CURRENT_SELECTOR);
        let failure = generation
            .publish_with_pre_exchange(&expected_prior, || {
                std::fs::remove_file(&selector)?;
                symlink("generations/raced-live", &selector)
            })
            .unwrap_err();
        drop(failure.recovery);
        assert_eq!(
            std::fs::read_link(&selector).unwrap(),
            PathBuf::from(StartupGenerationName::for_publication(effect).selector_target())
        );
    }

    #[test]
    fn publication_start_is_never_disposable_and_post_exchange_membership_is_exact() {
        let root = TestRoot::new();
        let effect = Uuid::new_v4();
        let generation = StartupGenerationDirectory::create(&root.0, effect, effect).unwrap();
        root.install_current("boot-live");
        let prior = observe_current_selector(&root.0).unwrap();
        let generation = seal_generation(generation, &[]).unwrap();
        let seal = generation.evidence().clone();
        let failure = generation
            .publish_with_pre_exchange(&prior, || Err(invalid_state("injected stop")))
            .unwrap_err();
        drop(failure.recovery);
        assert!(
            StartupGeneration::<Sealed>::open_existing(
                &root.0,
                effect,
                effect,
                &seal.sealed_digest,
                0,
                0,
            )
            .is_err()
        );
        StartupGeneration::<PublicationStarted>::open_existing(
            &root.0,
            effect,
            effect,
            &seal.sealed_digest,
            0,
            0,
        )
        .unwrap();

        let root = TestRoot::new();
        let effect = Uuid::new_v4();
        let generation = StartupGenerationDirectory::create(&root.0, effect, effect).unwrap();
        root.install_current("boot-live");
        let prior = observe_current_selector(&root.0).unwrap();
        let generation = seal_generation(generation, &[]).unwrap();
        let (generation, _) = generation.publish(&prior).unwrap();
        let injected = generation
            .path()
            .join(format!("{}.conf", sorted_workshops()[0]));
        std::fs::write(&injected, b"server { return 500; }\n").unwrap();
        std::fs::set_permissions(&injected, std::fs::Permissions::from_mode(FILE_MODE)).unwrap();
        assert!(generation.observe_selected().is_err());
    }
}
