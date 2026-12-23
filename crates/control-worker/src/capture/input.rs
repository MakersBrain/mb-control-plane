use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub const MAX_SOURCE_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_BATCH_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_BATCH_PAGES: usize = 2_000;

#[derive(Debug)]
struct InputCandidate {
    path: PathBuf,
    sequence: String,
    bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaType {
    Pdf,
    Png,
    Jpeg,
    Eml,
}

impl MediaType {
    pub fn mime(self) -> &'static str {
        match self {
            Self::Pdf => "application/pdf",
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Eml => "message/rfc822",
        }
    }
}

#[derive(Debug, Clone)]
pub struct InspectedInput {
    pub path: PathBuf,
    pub media: MediaType,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub page_count: usize,
    pub sequence: String,
    pub ordinal: usize,
}

#[derive(Debug, Clone)]
pub struct InspectionFailure {
    pub path: PathBuf,
    pub code: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalSource {
    pub input_index: usize,
    pub pages: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalGroup {
    pub id: String,
    pub sources: Vec<LogicalSource>,
}

#[derive(Debug, thiserror::Error)]
pub enum InputError {
    #[error("input path is unavailable: {0}")]
    Unavailable(PathBuf),
    #[error("symbolic links are not accepted: {0}")]
    Symlink(PathBuf),
    #[error("unsupported input media: {0}")]
    Unsupported(PathBuf),
    #[error("input is empty or exceeds the {MAX_SOURCE_BYTES}-byte limit: {0}")]
    SourceSize(PathBuf),
    #[error("batch exceeds a configured size or page bound")]
    BatchLimit,
    #[error("malformed or encrypted PDF: {0}")]
    InvalidPdf(PathBuf),
    #[error("malformed email container: {0}")]
    InvalidEmail(PathBuf),
    #[error("invalid manifest: {0}")]
    Manifest(String),
    #[error("input read failed: {0}")]
    Read(PathBuf),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    groups: Vec<ManifestGroup>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestGroup {
    id: String,
    sources: Vec<ManifestSource>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestSource {
    path: PathBuf,
    pages: Option<String>,
}

pub fn inspect_inputs(
    arguments: &[PathBuf],
    recursive: bool,
) -> Result<Vec<InspectedInput>, InputError> {
    let mut candidates = Vec::new();
    for (top_ordinal, argument) in arguments.iter().enumerate() {
        expand_argument(argument, recursive, top_ordinal, &mut candidates)?;
    }
    inspect_candidates(candidates)
}

/// Expands a batch without letting one malformed input hide independent valid
/// inputs. Global batch bounds remain fatal because accepting only an implicit
/// prefix would make operator intent ambiguous.
pub fn inspect_inputs_best_effort(
    arguments: &[PathBuf],
    recursive: bool,
) -> Result<(Vec<InspectedInput>, Vec<InspectionFailure>), InputError> {
    let mut candidates = Vec::new();
    let mut failures = Vec::new();
    for (top_ordinal, argument) in arguments.iter().enumerate() {
        expand_argument_best_effort(
            argument,
            recursive,
            top_ordinal,
            &mut candidates,
            &mut failures,
        );
    }
    let mut inputs = Vec::new();
    let mut total_bytes = 0_u64;
    let mut total_pages = 0_usize;
    for candidate in candidates {
        let candidate_path = candidate.path.clone();
        match inspect_candidates(vec![candidate]) {
            Ok(mut inspected) => {
                let mut input = inspected.pop().ok_or(InputError::BatchLimit)?;
                total_bytes = total_bytes
                    .checked_add(input.bytes.len() as u64)
                    .ok_or(InputError::BatchLimit)?;
                total_pages = total_pages
                    .checked_add(input.page_count)
                    .ok_or(InputError::BatchLimit)?;
                if total_bytes > MAX_BATCH_BYTES || total_pages > MAX_BATCH_PAGES {
                    return Err(InputError::BatchLimit);
                }
                input.ordinal = inputs.len();
                inputs.push(input);
            }
            Err(error) => failures.push(InspectionFailure {
                path: input_error_path(&error).unwrap_or(candidate_path),
                code: input_error_code(&error),
            }),
        }
    }
    Ok((inputs, failures))
}

fn expand_argument_best_effort(
    path: &Path,
    recursive: bool,
    top_ordinal: usize,
    output: &mut Vec<InputCandidate>,
    failures: &mut Vec<InspectionFailure>,
) {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => {
            failures.push(InspectionFailure {
                path: path.to_owned(),
                code: "input_unavailable",
            });
            return;
        }
    };
    if metadata.file_type().is_symlink() {
        failures.push(InspectionFailure {
            path: path.to_owned(),
            code: "symlink_rejected",
        });
    } else if metadata.is_file() {
        append_file_best_effort(path, format!("argument-{top_ordinal}"), output, failures);
    } else if metadata.is_dir() {
        expand_directory_best_effort(path, recursive, top_ordinal, output, failures);
    } else {
        failures.push(InspectionFailure {
            path: path.to_owned(),
            code: "unsupported_media",
        });
    }
}

fn expand_directory_best_effort(
    directory: &Path,
    recursive: bool,
    top_ordinal: usize,
    output: &mut Vec<InputCandidate>,
    failures: &mut Vec<InspectionFailure>,
) {
    let read_dir = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(_) => {
            failures.push(InspectionFailure {
                path: directory.to_owned(),
                code: "input_unavailable",
            });
            return;
        }
    };
    let mut entries = Vec::new();
    for entry in read_dir {
        match entry {
            Ok(entry) => entries.push(entry),
            Err(_) => failures.push(InspectionFailure {
                path: directory.to_owned(),
                code: "input_unavailable",
            }),
        }
    }
    entries.sort_by_key(std::fs::DirEntry::file_name);
    let sequence = format!("argument-{top_ordinal}:{}", directory.display());
    for entry in entries {
        let path = entry.path();
        match entry.file_type() {
            Ok(file_type) if file_type.is_symlink() => failures.push(InspectionFailure {
                path,
                code: "symlink_rejected",
            }),
            Ok(file_type) if file_type.is_file() => {
                append_file_best_effort(&path, sequence.clone(), output, failures);
            }
            Ok(file_type) if file_type.is_dir() && recursive => {
                expand_directory_best_effort(&path, true, top_ordinal, output, failures);
            }
            Ok(_) => {}
            Err(_) => failures.push(InspectionFailure {
                path,
                code: "input_unavailable",
            }),
        }
    }
}

fn input_error_code(error: &InputError) -> &'static str {
    match error {
        InputError::Unavailable(_) | InputError::Read(_) => "input_unavailable",
        InputError::Symlink(_) => "symlink_rejected",
        InputError::Unsupported(_) => "unsupported_media",
        InputError::SourceSize(_) => "source_size",
        InputError::InvalidPdf(_) => "invalid_pdf",
        InputError::InvalidEmail(_) => "invalid_email",
        InputError::Manifest(_) => "invalid_manifest",
        InputError::BatchLimit => "batch_limit",
    }
}

fn input_error_path(error: &InputError) -> Option<PathBuf> {
    match error {
        InputError::Unavailable(path)
        | InputError::Symlink(path)
        | InputError::Unsupported(path)
        | InputError::SourceSize(path)
        | InputError::InvalidPdf(path)
        | InputError::InvalidEmail(path)
        | InputError::Read(path) => Some(path.clone()),
        InputError::BatchLimit | InputError::Manifest(_) => None,
    }
}

fn expand_argument(
    path: &Path,
    recursive: bool,
    top_ordinal: usize,
    output: &mut Vec<InputCandidate>,
) -> Result<(), InputError> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| InputError::Unavailable(path.to_owned()))?;
    if metadata.file_type().is_symlink() {
        return Err(InputError::Symlink(path.to_owned()));
    }
    if metadata.is_file() {
        output.extend(expand_file(path, format!("argument-{top_ordinal}"))?);
        return Ok(());
    }
    if !metadata.is_dir() {
        return Err(InputError::Unsupported(path.to_owned()));
    }
    expand_directory(path, recursive, top_ordinal, output)
}

fn expand_directory(
    directory: &Path,
    recursive: bool,
    top_ordinal: usize,
    output: &mut Vec<InputCandidate>,
) -> Result<(), InputError> {
    let mut entries = std::fs::read_dir(directory)
        .map_err(|_| InputError::Unavailable(directory.to_owned()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| InputError::Unavailable(directory.to_owned()))?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    let sequence = format!("argument-{top_ordinal}:{}", directory.display());
    for entry in entries {
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|_| InputError::Unavailable(path.clone()))?;
        if file_type.is_symlink() {
            return Err(InputError::Symlink(path));
        }
        if file_type.is_file() {
            output.extend(expand_file(&path, sequence.clone())?);
        } else if file_type.is_dir() && recursive {
            expand_directory(&path, true, top_ordinal, output)?;
        }
    }
    Ok(())
}

fn inspect_candidates(candidates: Vec<InputCandidate>) -> Result<Vec<InspectedInput>, InputError> {
    let mut total_bytes = 0_u64;
    let mut total_pages = 0_usize;
    let mut output = Vec::with_capacity(candidates.len());
    for (ordinal, candidate) in candidates.into_iter().enumerate() {
        let InputCandidate {
            path,
            sequence,
            bytes,
        } = candidate;
        let length = match &bytes {
            Some(bytes) => bytes.len() as u64,
            None => std::fs::symlink_metadata(&path)
                .map_err(|_| InputError::Unavailable(path.clone()))?
                .len(),
        };
        if length == 0 || length > MAX_SOURCE_BYTES {
            return Err(InputError::SourceSize(path));
        }
        total_bytes = total_bytes
            .checked_add(length)
            .ok_or(InputError::BatchLimit)?;
        if total_bytes > MAX_BATCH_BYTES {
            return Err(InputError::BatchLimit);
        }
        let bytes = match bytes {
            Some(bytes) => bytes,
            None => std::fs::read(&path).map_err(|_| InputError::Read(path.clone()))?,
        };
        let media = detect_media(&path, &bytes)?;
        let page_count = match media {
            MediaType::Pdf => inspect_pdf(&path, &bytes)?,
            MediaType::Png | MediaType::Jpeg | MediaType::Eml => 1,
        };
        total_pages = total_pages
            .checked_add(page_count)
            .ok_or(InputError::BatchLimit)?;
        if total_pages > MAX_BATCH_PAGES {
            return Err(InputError::BatchLimit);
        }
        output.push(InspectedInput {
            sha256: hex_digest(&bytes),
            path,
            media,
            bytes,
            page_count,
            sequence,
            ordinal,
        });
    }
    Ok(output)
}

fn append_file_best_effort(
    path: &Path,
    sequence: String,
    output: &mut Vec<InputCandidate>,
    failures: &mut Vec<InspectionFailure>,
) {
    match expand_file(path, sequence) {
        Ok(candidates) => output.extend(candidates),
        Err(error) => failures.push(InspectionFailure {
            path: input_error_path(&error).unwrap_or_else(|| path.to_owned()),
            code: input_error_code(&error),
        }),
    }
}

fn expand_file(path: &Path, sequence: String) -> Result<Vec<InputCandidate>, InputError> {
    Ok(vec![InputCandidate {
        path: path.to_owned(),
        sequence,
        bytes: None,
    }])
}

fn detect_media(path: &Path, bytes: &[u8]) -> Result<MediaType, InputError> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase);
    let media = if bytes.starts_with(b"%PDF-") {
        MediaType::Pdf
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        MediaType::Png
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        MediaType::Jpeg
    } else if extension.as_deref() == Some("eml") && mailparse::parse_mail(bytes).is_ok() {
        MediaType::Eml
    } else {
        return Err(InputError::Unsupported(path.to_owned()));
    };
    let extension_matches = matches!(
        (media, extension.as_deref()),
        (MediaType::Pdf, Some("pdf"))
            | (MediaType::Png, Some("png"))
            | (MediaType::Jpeg, Some("jpg" | "jpeg"))
            | (MediaType::Eml, Some("eml"))
    );
    if !extension_matches {
        return Err(InputError::Unsupported(path.to_owned()));
    }
    Ok(media)
}

fn inspect_pdf(path: &Path, bytes: &[u8]) -> Result<usize, InputError> {
    let options = lopdf::LoadOptions::with_max_decompressed_size(MAX_SOURCE_BYTES as usize);
    let document = lopdf::Document::load_mem_with_options(bytes, options)
        .map_err(|_| InputError::InvalidPdf(path.to_owned()))?;
    if document.is_encrypted() {
        return Err(InputError::InvalidPdf(path.to_owned()));
    }
    let pages = document.get_pages().len();
    if pages == 0 {
        return Err(InputError::InvalidPdf(path.to_owned()));
    }
    Ok(pages)
}

pub fn groups_for_file_mode(inputs: &[InspectedInput]) -> Vec<LogicalGroup> {
    inputs
        .iter()
        .enumerate()
        .map(|(index, input)| LogicalGroup {
            id: format!("invoice-{:04}", index + 1),
            sources: vec![LogicalSource {
                input_index: index,
                pages: (1..=input.page_count).collect(),
            }],
        })
        .collect()
}

pub fn groups_for_page_mode(inputs: &[InspectedInput]) -> Vec<LogicalGroup> {
    let mut groups = Vec::new();
    for (input_index, input) in inputs.iter().enumerate() {
        for page in 1..=input.page_count {
            groups.push(LogicalGroup {
                id: format!("invoice-{:04}", groups.len() + 1),
                sources: vec![LogicalSource {
                    input_index,
                    pages: vec![page],
                }],
            });
        }
    }
    groups
}

pub fn inspect_manifest(
    manifest_path: &Path,
    max_pages: usize,
) -> Result<(Vec<InspectedInput>, Vec<LogicalGroup>), InputError> {
    let bytes = std::fs::read(manifest_path)
        .map_err(|_| InputError::Unavailable(manifest_path.to_owned()))?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|error| InputError::Manifest(error.to_string()))?;
    if manifest.groups.is_empty() {
        return Err(InputError::Manifest("groups must not be empty".into()));
    }
    let base = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut unique_paths = BTreeMap::<PathBuf, usize>::new();
    let mut candidates = Vec::new();
    for group in &manifest.groups {
        for source in &group.sources {
            let path = if source.path.is_absolute() {
                source.path.clone()
            } else {
                base.join(&source.path)
            };
            if !unique_paths.contains_key(&path) {
                let index = candidates.len();
                unique_paths.insert(path.clone(), index);
                candidates.push(InputCandidate {
                    path,
                    sequence: format!("manifest-{index}"),
                    bytes: None,
                });
            }
        }
    }
    let inputs = inspect_candidates(candidates)?;
    let mut ids = BTreeSet::new();
    let mut covered = BTreeSet::new();
    let mut groups = Vec::with_capacity(manifest.groups.len());
    for group in manifest.groups {
        if group.id.is_empty() || !ids.insert(group.id.clone()) || group.sources.is_empty() {
            return Err(InputError::Manifest(
                "group IDs must be non-empty and unique".into(),
            ));
        }
        let source_count = group.sources.len();
        let mut resolved = Vec::new();
        let mut media = None;
        let mut page_total = 0_usize;
        for source in group.sources {
            let path = if source.path.is_absolute() {
                source.path
            } else {
                base.join(source.path)
            };
            let input_index = *unique_paths
                .get(&path)
                .ok_or_else(|| InputError::Manifest("source resolution failed".into()))?;
            let input = &inputs[input_index];
            if let Some(previous) = media
                && previous != input.media
            {
                return Err(InputError::Manifest(
                    "PDF and image sources cannot be mixed".into(),
                ));
            }
            media = Some(input.media);
            let pages = match input.media {
                MediaType::Pdf => {
                    if source_count != 1 {
                        return Err(InputError::Manifest(
                            "a PDF group must contain exactly one source".into(),
                        ));
                    }
                    parse_page_range(source.pages.as_deref(), input.page_count)?
                }
                MediaType::Png | MediaType::Jpeg | MediaType::Eml => {
                    if source.pages.is_some() {
                        return Err(InputError::Manifest(
                            "single-part sources must not specify pages".into(),
                        ));
                    }
                    vec![1]
                }
            };
            page_total = page_total
                .checked_add(pages.len())
                .ok_or(InputError::BatchLimit)?;
            for page in &pages {
                if !covered.insert((input_index, *page)) {
                    return Err(InputError::Manifest(
                        "a page is used by multiple groups".into(),
                    ));
                }
            }
            resolved.push(LogicalSource { input_index, pages });
        }
        if page_total == 0 || page_total > max_pages {
            return Err(InputError::Manifest("group exceeds the page limit".into()));
        }
        groups.push(LogicalGroup {
            id: group.id,
            sources: resolved,
        });
    }
    Ok((inputs, groups))
}

fn parse_page_range(value: Option<&str>, page_count: usize) -> Result<Vec<usize>, InputError> {
    let value = value.ok_or_else(|| InputError::Manifest("PDF pages are required".into()))?;
    let (first, last) = match value.split_once('-') {
        Some((first, last)) => (parse_page(first)?, parse_page(last)?),
        None => {
            let page = parse_page(value)?;
            (page, page)
        }
    };
    if first > last || last > page_count {
        return Err(InputError::Manifest("PDF page range is invalid".into()));
    }
    Ok((first..=last).collect())
}

fn parse_page(value: &str) -> Result<usize, InputError> {
    value
        .parse::<usize>()
        .ok()
        .filter(|page| *page > 0)
        .ok_or_else(|| InputError::Manifest("page numbers must be positive integers".into()))
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_ranges_are_inclusive_and_consecutive() {
        assert_eq!(parse_page_range(Some("2-4"), 5).unwrap(), vec![2, 3, 4]);
        assert!(parse_page_range(Some("4-2"), 5).is_err());
        assert!(parse_page_range(Some("0"), 5).is_err());
        assert!(parse_page_range(Some("6"), 5).is_err());
        assert!(parse_page_range(Some("1,3"), 5).is_err());
    }

    #[test]
    fn media_requires_matching_magic_and_extension() {
        assert!(matches!(
            detect_media(Path::new("scan.JPG"), &[0xff, 0xd8, 0xff, 0]),
            Ok(MediaType::Jpeg)
        ));
        assert!(detect_media(Path::new("scan.png"), &[0xff, 0xd8, 0xff]).is_err());
    }

    #[test]
    fn page_mode_has_stable_complete_coverage() {
        let inputs = vec![InspectedInput {
            path: "batch.pdf".into(),
            media: MediaType::Pdf,
            bytes: vec![1],
            sha256: "digest".into(),
            page_count: 3,
            sequence: "sequence".into(),
            ordinal: 0,
        }];
        let groups = groups_for_page_mode(&inputs);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[1].sources[0].pages, vec![2]);
    }

    #[test]
    fn best_effort_inspection_retains_valid_siblings() {
        let directory =
            std::env::temp_dir().join(format!("invoice-input-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("a.jpg"), [0xff, 0xd8, 0xff, 0xd9]).unwrap();
        std::fs::write(directory.join("b.txt"), b"not an invoice").unwrap();

        let (inputs, failures) =
            inspect_inputs_best_effort(std::slice::from_ref(&directory), false).unwrap();

        assert_eq!(inputs.len(), 1);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].code, "unsupported_media");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn email_containers_are_preserved_for_document_understanding() {
        let directory =
            std::env::temp_dir().join(format!("invoice-email-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let email = directory.join("message.eml");
        std::fs::write(
            &email,
            b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nprivate body\r\n--x\r\nContent-Type: image/jpeg\r\nContent-Disposition: inline; filename=logo.jpg\r\nContent-Transfer-Encoding: base64\r\n\r\n/9j/2Q==\r\n--x\r\nContent-Type: image/jpeg\r\nContent-Disposition: attachment; filename=invoice.jpg\r\nContent-Transfer-Encoding: base64\r\n\r\n/9j/2Q==\r\n--x--\r\n",
        )
        .unwrap();

        let inputs = inspect_inputs(std::slice::from_ref(&email), false).unwrap();

        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].media, MediaType::Eml);
        assert_eq!(inputs[0].path, email);
        assert!(inputs[0].bytes.windows(4).any(|value| value == b"body"));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn email_without_supported_attachments_is_supported() {
        let directory =
            std::env::temp_dir().join(format!("invoice-email-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let email = directory.join("message.eml");
        std::fs::write(
            &email,
            b"Content-Type: text/plain\r\n\r\nemail body is not an invoice attachment\r\n",
        )
        .unwrap();

        let inputs = inspect_inputs(std::slice::from_ref(&email), false).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].media, MediaType::Eml);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
