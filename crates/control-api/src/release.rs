//! Signed application-release manifest contracts and validation.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// Maximum tenant count admitted into one atomic fleet snapshot.
pub const MAX_FLEET_TENANTS: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Complete signed application-release manifest.
pub struct ApplicationReleaseManifest {
    /// Manifest schema version.
    pub schema_version: u32,
    /// Immutable release identity.
    pub release_id: String,
    /// Full source revision digest.
    pub source_commit: String,
    /// RFC 3339 build timestamp.
    pub built_at: String,
    /// Qualified Odoo runtime descriptor.
    pub odoo_runtime: OdooRuntimeDescriptor,
    /// Qualified extension bundle descriptor.
    pub extension_bundle: ExtensionBundleDescriptor,
    /// Per-platform runtime and extension qualifications.
    pub pair_qualifications: Vec<PairQualification>,
    /// Exact addon-version inventory.
    pub addons: BTreeMap<String, String>,
    /// Locked Python dependency inventory.
    pub locked_dependencies: Vec<LockedDependency>,
    /// Releases from which this release can upgrade.
    pub upgradeable_from: Vec<String>,
    /// Compatibility retained for each source release.
    pub database_runtime_compatibility: BTreeMap<String, RuntimeCompatibility>,
    /// Required control-bridge contract version.
    pub bridge_contract: String,
    /// Digest of the bridge contract.
    pub bridge_contract_digest: String,
    /// Target database schema epoch.
    pub schema_epoch: u64,
    /// Operational change classification.
    pub change_class: ChangeClass,
    /// Postconditions required before activation.
    pub required_postconditions: Vec<Postcondition>,
    /// Capability-registry version used for admission.
    pub capability_registry_version: u32,
    /// Detached admission-signature evidence.
    pub admission_signature: EvidenceObject,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Signed identity and platform manifests for the Odoo runtime.
pub struct OdooRuntimeDescriptor {
    /// Immutable upstream OCI reference.
    pub official_source_ref: String,
    /// Immutable deployed OCI reference.
    pub deployment_ref: String,
    /// Runtime image-index subject digest.
    pub subject_digest: String,
    /// Kind of OCI object identified by the subject digest.
    pub subject_kind: SubjectKind,
    /// Odoo release series.
    pub version: String,
    /// Qualified runtime platform manifests.
    pub platforms: Vec<OdooRuntimePlatform>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// One platform-specific Odoo runtime manifest.
pub struct OdooRuntimePlatform {
    /// Target operating-system platform.
    pub platform: Platform,
    /// OCI platform-manifest digest.
    pub manifest_digest: String,
    /// OCI image-config digest.
    pub config_digest: String,
    /// Runtime admission evidence.
    pub evidence: RuntimeEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Evidence used to admit one runtime platform.
pub struct RuntimeEvidence {
    /// Runtime software bill of materials.
    pub sbom: EvidenceObject,
    /// Runtime vulnerability report.
    pub vulnerability_report: EvidenceObject,
    /// Pinned scanner identity.
    pub scanner: String,
    /// Advisory database snapshot timestamp.
    pub advisory_snapshot_at: String,
    /// Admission-policy digest.
    pub policy_digest: String,
    /// Provenance class of the SBOM.
    pub sbom_kind: SbomKind,
    /// Capability-check result digest.
    pub capability_checks_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Signed identity and platform manifests for the extension bundle.
pub struct ExtensionBundleDescriptor {
    /// Immutable extension OCI reference.
    pub oci_ref: String,
    /// Extension image-index subject digest.
    pub subject_digest: String,
    /// Kind of OCI object identified by the subject digest.
    pub subject_kind: SubjectKind,
    /// Qualified extension platform manifests.
    pub platforms: Vec<ExtensionPlatform>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// One platform-specific extension bundle manifest.
pub struct ExtensionPlatform {
    /// Target operating-system platform.
    pub platform: Platform,
    /// OCI platform-manifest digest.
    pub manifest_digest: String,
    /// OCI image-config digest.
    pub config_digest: String,
    /// Installed extension payload digest.
    pub payload_digest: String,
    /// Python implementation used by the bundle.
    pub python_implementation: String,
    /// Python ABI tag.
    pub python_abi: String,
    /// Python platform tag.
    pub python_platform: String,
    /// Dependency inventory digest.
    pub dependency_inventory_digest: String,
    /// Dependency lock-file digest.
    pub lock_file_digest: String,
    /// Exact Odoo runtime used for qualification.
    pub qualified_odoo_runtime: QualifiedOdooRuntime,
    /// Extension signature evidence.
    pub signature: EvidenceObject,
    /// Extension software bill of materials.
    pub sbom: EvidenceObject,
    /// Extension vulnerability report.
    pub vulnerability_report: EvidenceObject,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Odoo runtime identity bound into extension qualification.
pub struct QualifiedOdooRuntime {
    /// Immutable upstream OCI reference.
    pub official_source_ref: String,
    /// Immutable deployed OCI reference.
    pub deployment_ref: String,
    /// Runtime subject digest.
    pub subject_digest: String,
    /// Kind of OCI object identified by the subject digest.
    pub subject_kind: SubjectKind,
    /// Qualified operating-system platform.
    pub platform: Platform,
    /// Qualified runtime manifest digest.
    pub manifest_digest: String,
    /// Qualified runtime config digest.
    pub config_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Evidence that one runtime and extension platform pair was tested together.
pub struct PairQualification {
    /// Qualified operating-system platform.
    pub platform: Platform,
    /// Qualified Odoo manifest digest.
    pub odoo_manifest_digest: String,
    /// Qualified extension manifest digest.
    pub extension_manifest_digest: String,
    /// Qualified extension payload digest.
    pub payload_digest: String,
    /// Qualification disposition.
    pub qualification_result: QualificationResult,
    /// Digest binding the qualification inputs and result.
    pub qualification_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
/// OCI operating-system platform identity.
pub struct Platform {
    /// Operating-system name.
    pub os: String,
    /// CPU architecture name.
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Optional architecture variant.
    pub variant: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// Immutable reference and digests for one evidence artifact.
pub struct EvidenceObject {
    /// OCI reference for the evidence object.
    pub reference: String,
    /// Subject digest covered by the evidence.
    pub subject_digest: String,
    /// SHA-256 digest of the evidence content.
    pub sha256_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// One exact dependency pinned into the extension bundle.
pub struct LockedDependency {
    /// Dependency package name.
    pub name: String,
    /// Exact dependency version.
    pub version: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Supported OCI subject object kind.
pub enum SubjectKind {
    /// Multi-platform OCI image index.
    ImageIndex,
    /// Single-platform OCI image manifest.
    ImageManifest,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Provenance class for a software bill of materials.
pub enum SbomKind {
    /// SBOM observed from the built artifact.
    Observed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Admitted platform-pair qualification result.
pub enum QualificationResult {
    /// The paired qualification passed.
    Passed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
/// Operational release change classification.
pub enum ChangeClass {
    /// Routine compatible release.
    A,
    /// Release requiring retained read-write compatibility.
    B,
    /// Breaking release requiring stronger rollout controls.
    C,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
/// Compatibility of a source database with the target runtime.
pub enum RuntimeCompatibility {
    /// Source runtime cannot be retained.
    None,
    /// Source runtime may retain read-only access.
    ReadOnly,
    /// Source runtime may retain read-write access.
    ReadWrite,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
/// Durable postcondition required before release activation.
pub enum Postcondition {
    /// Capability registry loads successfully.
    RegistryLoad,
    /// Installed addon versions match the manifest.
    InstalledVersions,
    /// Migration ledger reaches the target epoch.
    MigrationLedger,
    /// Required database columns exist.
    RequiredColumns,
    /// XML identifier ownership is valid.
    XmlidOwnership,
    /// Runtime health checks pass.
    Health,
}

#[derive(Debug, Error, PartialEq, Eq)]
/// Semantic validation failure for a signed release manifest.
pub enum ManifestError {
    #[error("unsupported application release schema version")]
    /// Manifest schema version is unsupported.
    SchemaVersion,
    #[error("release_id must be an immutable Odoo release identifier")]
    /// Release identity is malformed.
    ReleaseId,
    #[error("source_commit must be a full hexadecimal commit digest")]
    /// Source revision is malformed.
    SourceCommit,
    #[error("an OCI identity or evidence digest is invalid")]
    /// A required digest is malformed.
    Digest,
    #[error("an OCI reference is not bound to its declared subject digest")]
    /// An OCI reference is not digest-bound correctly.
    OciReference,
    #[error("timestamp is not RFC 3339")]
    /// A required timestamp is malformed.
    Timestamp,
    #[error("release contains a blank or unsupported platform value")]
    /// A required platform value is blank or unsupported.
    BlankValue,
    #[error("platform descriptors must be unique and have exact runtime/extension parity")]
    /// Platform sets are duplicated or disagree.
    Platforms,
    #[error("extension qualification does not exactly equal the selected Odoo runtime")]
    /// Extension qualification names a different runtime.
    QualifiedRuntime,
    #[error("pair qualification is absent, duplicated, mismatched, or has an invalid digest")]
    /// Paired qualification is absent or inconsistent.
    PairQualification,
    #[error("schema and capability registry versions must be positive")]
    /// A required positive version is invalid.
    Version,
    #[error("release compatibility contains a duplicate or unknown source release")]
    /// Upgrade compatibility names an invalid source.
    CompatibilitySource,
    #[error("required postconditions must be unique and include registry_load and health")]
    /// Required postconditions are incomplete or duplicated.
    Postconditions,
    #[error("class B requires a retained source runtime declared read-write compatible")]
    /// Class-B compatibility does not retain read-write support.
    ClassBCompatibility,
}

impl ApplicationReleaseManifest {
    /// Canonical bytes covered by the detached admission signature. The
    /// signature locator is the envelope and is deliberately excluded so the
    /// signed payload does not contain a circular reference to its own bundle.
    pub fn admission_payload(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut value = serde_json::to_value(self)?;
        value
            .as_object_mut()
            .expect("application release serializes as an object")
            .remove("admission_signature");
        serde_jcs::to_vec(&value)
    }

    /// Validates every identity, digest, platform pairing, compatibility rule,
    /// and required postcondition in the signed manifest.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != 2 {
            return Err(ManifestError::SchemaVersion);
        }
        if !release_id(&self.release_id) {
            return Err(ManifestError::ReleaseId);
        }
        if !hex_digest(&self.source_commit, 40, 64) {
            return Err(ManifestError::SourceCommit);
        }
        if OffsetDateTime::parse(&self.built_at, &Rfc3339).is_err() {
            return Err(ManifestError::Timestamp);
        }
        if self.schema_epoch == 0 || self.capability_registry_version == 0 {
            return Err(ManifestError::Version);
        }
        if self.odoo_runtime.version.trim().is_empty()
            || self.bridge_contract.trim().is_empty()
            || self.addons.values().any(|v| v.trim().is_empty())
            || self
                .locked_dependencies
                .iter()
                .any(|value| value.name.trim().is_empty() || value.version.trim().is_empty())
        {
            return Err(ManifestError::BlankValue);
        }
        if self
            .locked_dependencies
            .iter()
            .map(|value| &value.name)
            .collect::<HashSet<_>>()
            .len()
            != self.locked_dependencies.len()
        {
            return Err(ManifestError::BlankValue);
        }
        for digest in [
            &self.odoo_runtime.subject_digest,
            &self.extension_bundle.subject_digest,
            &self.bridge_contract_digest,
        ] {
            require_digest(digest)?;
        }
        require_oci_ref(
            &self.odoo_runtime.official_source_ref,
            &self.odoo_runtime.subject_digest,
        )?;
        require_oci_ref(
            &self.odoo_runtime.deployment_ref,
            &self.odoo_runtime.subject_digest,
        )?;
        require_oci_ref(
            &self.extension_bundle.oci_ref,
            &self.extension_bundle.subject_digest,
        )?;
        validate_evidence(&self.admission_signature)?;
        if self.odoo_runtime.platforms.is_empty()
            || self.odoo_runtime.platforms.len() != self.extension_bundle.platforms.len()
            || self.odoo_runtime.platforms.len() != self.pair_qualifications.len()
        {
            return Err(ManifestError::Platforms);
        }

        let mut runtime_platforms = HashSet::new();
        for runtime in &self.odoo_runtime.platforms {
            validate_platform(&runtime.platform)?;
            if !runtime_platforms.insert(runtime.platform.clone()) {
                return Err(ManifestError::Platforms);
            }
            require_digest(&runtime.manifest_digest)?;
            require_digest(&runtime.config_digest)?;
            validate_evidence(&runtime.evidence.sbom)?;
            validate_evidence(&runtime.evidence.vulnerability_report)?;
            require_digest(&runtime.evidence.policy_digest)?;
            require_digest(&runtime.evidence.capability_checks_digest)?;
            if runtime.evidence.scanner.trim().is_empty()
                || OffsetDateTime::parse(&runtime.evidence.advisory_snapshot_at, &Rfc3339).is_err()
            {
                return Err(ManifestError::Timestamp);
            }
        }
        let mut extension_platforms = HashSet::new();
        for extension in &self.extension_bundle.platforms {
            validate_platform(&extension.platform)?;
            if !extension_platforms.insert(extension.platform.clone()) {
                return Err(ManifestError::Platforms);
            }
            for digest in [
                &extension.manifest_digest,
                &extension.config_digest,
                &extension.payload_digest,
                &extension.dependency_inventory_digest,
                &extension.lock_file_digest,
            ] {
                require_digest(digest)?;
            }
            for evidence in [
                &extension.signature,
                &extension.sbom,
                &extension.vulnerability_report,
            ] {
                validate_evidence(evidence)?;
            }
            if extension.python_implementation != "cpython"
                || extension.python_abi.trim().is_empty()
                || extension.python_platform.trim().is_empty()
            {
                return Err(ManifestError::BlankValue);
            }
            let runtime = self
                .odoo_runtime
                .platforms
                .iter()
                .find(|r| r.platform == extension.platform)
                .ok_or(ManifestError::Platforms)?;
            let q = &extension.qualified_odoo_runtime;
            if q.official_source_ref != self.odoo_runtime.official_source_ref
                || q.deployment_ref != self.odoo_runtime.deployment_ref
                || q.subject_digest != self.odoo_runtime.subject_digest
                || q.subject_kind != self.odoo_runtime.subject_kind
                || q.platform != runtime.platform
                || q.manifest_digest != runtime.manifest_digest
                || q.config_digest != runtime.config_digest
            {
                return Err(ManifestError::QualifiedRuntime);
            }
            let pair = self
                .pair_qualifications
                .iter()
                .find(|p| p.platform == extension.platform)
                .ok_or(ManifestError::PairQualification)?;
            if pair.odoo_manifest_digest != runtime.manifest_digest
                || pair.extension_manifest_digest != extension.manifest_digest
                || pair.payload_digest != extension.payload_digest
                || pair.qualification_digest
                    != self.expected_pair_qualification_digest(extension, pair)
            {
                return Err(ManifestError::PairQualification);
            }
        }
        if runtime_platforms != extension_platforms
            || self
                .pair_qualifications
                .iter()
                .map(|p| &p.platform)
                .collect::<HashSet<_>>()
                .len()
                != self.pair_qualifications.len()
        {
            return Err(ManifestError::Platforms);
        }
        let sources: HashSet<_> = self.upgradeable_from.iter().collect();
        if sources.len() != self.upgradeable_from.len()
            || sources.contains(&self.release_id)
            || self
                .database_runtime_compatibility
                .keys()
                .any(|r| !sources.contains(r))
        {
            return Err(ManifestError::CompatibilitySource);
        }
        let postconditions: HashSet<_> = self.required_postconditions.iter().collect();
        if postconditions.len() != self.required_postconditions.len()
            || !postconditions.contains(&Postcondition::RegistryLoad)
            || !postconditions.contains(&Postcondition::Health)
        {
            return Err(ManifestError::Postconditions);
        }
        if self.change_class == ChangeClass::B
            && !self
                .database_runtime_compatibility
                .values()
                .any(|v| *v == RuntimeCompatibility::ReadWrite)
        {
            return Err(ManifestError::ClassBCompatibility);
        }
        Ok(())
    }

    /// Returns the sole runtime platform and its exactly paired extension and
    /// qualification, or `None` when the manifest is not single-platform.
    pub fn selected_platform(
        &self,
    ) -> Option<(&OdooRuntimePlatform, &ExtensionPlatform, &PairQualification)> {
        if self.odoo_runtime.platforms.len() != 1 {
            return None;
        }
        let runtime = &self.odoo_runtime.platforms[0];
        Some((
            runtime,
            self.extension_bundle
                .platforms
                .iter()
                .find(|v| v.platform == runtime.platform)?,
            self.pair_qualifications
                .iter()
                .find(|v| v.platform == runtime.platform)?,
        ))
    }

    fn expected_pair_qualification_digest(
        &self,
        extension: &ExtensionPlatform,
        pair: &PairQualification,
    ) -> String {
        let value = json!({"runtime":&extension.qualified_odoo_runtime,
            "extension":{"subject_digest":&self.extension_bundle.subject_digest,"manifest_digest":&extension.manifest_digest,"config_digest":&extension.config_digest},
            "payload_digest":&extension.payload_digest,"bridge_contract_digest":&self.bridge_contract_digest,
            "addon_versions":&self.addons,"qualification_result":pair.qualification_result});
        format!(
            "sha256:{:x}",
            Sha256::digest(
                serde_jcs::to_vec(&value).expect("qualification serialization cannot fail")
            )
        )
    }
}

fn validate_platform(platform: &Platform) -> Result<(), ManifestError> {
    if platform.os != "linux"
        || platform.architecture.trim().is_empty()
        || platform
            .variant
            .as_ref()
            .is_some_and(|v| v.trim().is_empty())
    {
        Err(ManifestError::BlankValue)
    } else {
        Ok(())
    }
}
fn validate_evidence(e: &EvidenceObject) -> Result<(), ManifestError> {
    require_digest(&e.subject_digest)?;
    require_digest(&e.sha256_digest)?;
    require_oci_ref(&e.reference, &e.subject_digest)
}
fn require_digest(v: &str) -> Result<(), ManifestError> {
    sha256_digest(v).then_some(()).ok_or(ManifestError::Digest)
}
fn require_oci_ref(value: &str, digest: &str) -> Result<(), ManifestError> {
    let suffix = format!("@{digest}");
    if value.starts_with("http")
        || !value.ends_with(&suffix)
        || value[..value.len() - suffix.len()].trim().is_empty()
    {
        Err(ManifestError::OciReference)
    } else {
        Ok(())
    }
}
fn release_id(value: &str) -> bool {
    let Some((date, commit)) = value.strip_prefix("odoo-").and_then(|v| v.rsplit_once('-')) else {
        return false;
    };
    let parts: Vec<_> = date.split('.').collect();
    parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
        && hex_digest(commit, 7, 64)
}
fn sha256_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|d| hex_digest(d, 64, 64))
}
fn hex_digest(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::Value;

    fn digest(character: char) -> String {
        format!("sha256:{}", character.to_string().repeat(64))
    }

    fn evidence(character: char) -> Value {
        let subject = digest(character);
        json!({"reference":format!("registry.example/evidence@{subject}"),"subject_digest":subject,"sha256_digest":digest('f')})
    }

    pub(crate) fn fixture() -> ApplicationReleaseManifest {
        let platform = json!({"os":"linux","architecture":"amd64"});
        let runtime_subject = digest('1');
        let runtime_manifest = digest('2');
        let runtime_config = digest('3');
        let extension_subject = digest('4');
        let extension_manifest = digest('5');
        let extension_config = digest('6');
        let payload = digest('7');
        let qualified = json!({
            "official_source_ref":format!("docker.io/library/odoo@{runtime_subject}"),
            "deployment_ref":format!("docker.io/library/odoo@{runtime_subject}"),
            "subject_digest":runtime_subject,"subject_kind":"image_index","platform":platform,
            "manifest_digest":runtime_manifest,"config_digest":runtime_config
        });
        let addons = json!({"mb_control_bridge":"19.0.1.0.0"});
        let pair_input = json!({
            "runtime":qualified,
            "extension":{"subject_digest":extension_subject,"manifest_digest":extension_manifest,"config_digest":extension_config},
            "payload_digest":payload,"bridge_contract_digest":digest('8'),
            "addon_versions":addons,"qualification_result":"passed"
        });
        let qualification = format!(
            "sha256:{:x}",
            Sha256::digest(serde_jcs::to_vec(&pair_input).unwrap())
        );
        serde_json::from_value(json!({
            "schema_version":2,"release_id":"odoo-2026.08.21-abcdef0","source_commit":"a".repeat(40),
            "built_at":"2026-08-21T12:00:00Z",
            "odoo_runtime":{"official_source_ref":format!("docker.io/library/odoo@{runtime_subject}"),"deployment_ref":format!("docker.io/library/odoo@{runtime_subject}"),"subject_digest":runtime_subject,"subject_kind":"image_index","version":"19.0","platforms":[{"platform":platform,"manifest_digest":runtime_manifest,"config_digest":runtime_config,"evidence":{"sbom":evidence('9'),"vulnerability_report":evidence('a'),"scanner":"syft/grype pinned","advisory_snapshot_at":"2026-08-21T12:00:00Z","policy_digest":digest('b'),"sbom_kind":"observed","capability_checks_digest":digest('c')}}]},
            "extension_bundle":{"oci_ref":format!("registry.example/extension@{extension_subject}"),"subject_digest":extension_subject,"subject_kind":"image_index","platforms":[{"platform":platform,"manifest_digest":extension_manifest,"config_digest":extension_config,"payload_digest":payload,"python_implementation":"cpython","python_abi":"cp312","python_platform":"linux_x86_64","dependency_inventory_digest":digest('d'),"lock_file_digest":digest('e'),"qualified_odoo_runtime":qualified,"signature":evidence('b'),"sbom":evidence('c'),"vulnerability_report":evidence('d')}]},
            "pair_qualifications":[{"platform":platform,"odoo_manifest_digest":runtime_manifest,"extension_manifest_digest":extension_manifest,"payload_digest":payload,"qualification_result":"passed","qualification_digest":qualification}],
            "addons":addons,"locked_dependencies":[],"upgradeable_from":[],"database_runtime_compatibility":{},
            "bridge_contract":"mb_control/v1","bridge_contract_digest":digest('8'),"schema_epoch":1,"change_class":"A",
            "required_postconditions":["registry_load","health"],"capability_registry_version":1,"admission_signature":evidence('e')
        })).unwrap()
    }

    #[test]
    fn exact_paired_release_validates_and_tampering_fails_closed() {
        let manifest = fixture();
        assert_eq!(manifest.validate(), Ok(()));
        let mut tampered = manifest;
        tampered.extension_bundle.platforms[0].payload_digest = digest('0');
        assert_eq!(tampered.validate(), Err(ManifestError::PairQualification));
    }

    #[test]
    fn admission_payload_excludes_only_its_detached_signature_locator() {
        let mut manifest = fixture();
        let before = manifest.admission_payload().unwrap();
        manifest.admission_signature = serde_json::from_value(evidence('0')).unwrap();
        assert_eq!(before, manifest.admission_payload().unwrap());
        manifest.source_commit = "b".repeat(40);
        assert_ne!(before, manifest.admission_payload().unwrap());
    }
}
