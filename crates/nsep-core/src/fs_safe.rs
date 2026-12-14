//! Race-resistant no-follow filesystem helpers and streaming SHA-256 verification.
//!
//! On Unix platforms (`#[cfg(unix)]`), directory traversal, regular-file opening, and
//! staging destination creation use `rustix::fs::openat` with `OFlags::NOFOLLOW`,
//! `OFlags::DIRECTORY`, `OFlags::EXCL`, and `fstat` checks on open file descriptors.
//!
//! Platform limitation: non-Unix targets (`#[cfg(not(unix))]`) lack kernel `openat` +
//! `O_NOFOLLOW` primitives and fall back to user-space `symlink_metadata` + `create_new`
//! checks, which are not race-free against concurrent filesystem modifications.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{NsepError, Result};
use crate::limits::{
    checked_accumulate_payload_bytes, validate_single_payload_size, ResourceLimits,
    STREAM_CHUNK_SIZE_BYTES,
};
use crate::manifest::normalize_relative_path;

#[cfg(unix)]
pub(crate) fn map_nofollow_err(path_desc: &str, err: rustix::io::Errno) -> NsepError {
    if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::NOTDIR {
        return NsepError::UnsafePath(format!(
            "refused symlink or non-directory at `{path_desc}`: {err}"
        ));
    }
    NsepError::Io(err.into())
}

pub(crate) fn map_io_path_err(path_desc: &str, err: std::io::Error) -> NsepError {
    #[cfg(unix)]
    if let Some(raw) = err.raw_os_error() {
        let errno = rustix::io::Errno::from_raw_os_error(raw);
        if errno == rustix::io::Errno::LOOP || errno == rustix::io::Errno::NOTDIR {
            return NsepError::UnsafePath(format!(
                "refused symlink or non-directory component along `{path_desc}`: {err}"
            ));
        }
    }
    if err.kind() == std::io::ErrorKind::NotADirectory {
        return NsepError::UnsafePath(format!(
            "refused non-directory component along `{path_desc}`: {err}"
        ));
    }
    NsepError::Io(err)
}

/// Parent directory policy distinguishing operations that require an existing destination parent
/// from initialization/packaging workflows that safely create missing directories without
/// following symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParentDirPolicy {
    /// Parent directory must already exist as a regular non-symlink directory.
    RequireExisting,
    /// Missing directory segments are created component-by-component without following symlinks
    /// once the deepest existing ancestor is verified to be a safe regular directory.
    CreateSafe { owner_only: bool },
}

/// Replacement policy distinguishing strict no-clobber outputs from explicit atomic replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputReplacePolicy {
    /// Refuse to overwrite any pre-existing file, symlink, or directory.
    NoClobber,
    /// Atomically replace an existing regular file while still refusing symlinks/non-regular targets.
    ReplaceExistingAtomic,
}

/// Permission visibility policy applied on Unix regardless of permissive process `umask`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputVisibility {
    /// Secret-bearing files (`0o600` on Unix).
    PrivateOwnerOnly,
    /// Non-secret exports, trust stores, and receipts (`0o644` on Unix).
    PublicReadable,
}

pub(crate) fn path_parent_or_dot(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Validates syntactic safety of a path intended for a regular file output or input.
///
/// Rejects empty paths, NUL bytes, trailing path separators (which indicate directory paths), and
/// missing / `.` / `..` final filename components.
pub(crate) fn validate_regular_file_path_syntax(path: &Path) -> Result<()> {
    let raw = path.as_os_str();
    if raw.is_empty() {
        return Err(NsepError::UnsafePath(
            "regular file path must not be empty".to_string(),
        ));
    }
    let bytes = raw.as_encoded_bytes();
    if bytes.contains(&0) {
        return Err(NsepError::UnsafePath(
            "path must not contain NUL bytes".to_string(),
        ));
    }
    if bytes.ends_with(b"/") || bytes.ends_with(b"\\") {
        return Err(NsepError::UnsafePath(format!(
            "output file path `{}` ends with a directory separator instead of naming a regular file",
            path.display()
        )));
    }
    let file_name = path.file_name().ok_or_else(|| {
        NsepError::UnsafePath(format!(
            "path `{}` does not name a regular file",
            path.display()
        ))
    })?;
    if file_name == "." || file_name == ".." {
        return Err(NsepError::UnsafePath(format!(
            "invalid `.` or `..` file component in `{}`",
            path.display()
        )));
    }
    Ok(())
}

/// Validates syntactic safety of a path intended as an atomic newly created directory target
/// (e.g. `oort-pkg pack --out`), stripping harmless trailing directory separators (`foo/` -> `foo`)
/// while rejecting empty paths, NUL bytes, root paths, and `.` / `..` targets.
pub(crate) fn validate_new_dir_output_path_syntax(path: &Path) -> Result<std::path::PathBuf> {
    let raw = path.as_os_str();
    if raw.is_empty() {
        return Err(NsepError::UnsafePath(
            "directory output path must not be empty".to_string(),
        ));
    }
    if raw.as_encoded_bytes().contains(&0) {
        return Err(NsepError::UnsafePath(
            "path must not contain NUL bytes".to_string(),
        ));
    }
    let mut normalized = path.to_path_buf();
    while normalized.as_os_str().len() > 1 {
        let bytes = normalized.as_os_str().as_encoded_bytes();
        if !bytes.ends_with(b"/") && !bytes.ends_with(b"\\") {
            break;
        }
        let Some(trimmed) = normalized.to_str().map(|s| s.trim_end_matches(['/', '\\'])) else {
            return Err(NsepError::UnsafePath(format!(
                "non-UTF-8 directory path `{}` cannot be trimmed safely",
                path.display()
            )));
        };
        if trimmed.is_empty() {
            break;
        }
        normalized = std::path::PathBuf::from(trimmed);
    }
    let name = normalized.file_name().ok_or_else(|| {
        NsepError::UnsafePath(format!(
            "directory output path `{}` must name a target subdirectory (not root or `.`)",
            path.display()
        ))
    })?;
    if name == "." || name == ".." {
        return Err(NsepError::UnsafePath(format!(
            "directory output path `{}` must not end with `.` or `..`",
            path.display()
        )));
    }
    Ok(normalized)
}

pub(crate) fn check_no_intermediate_user_symlinks(dir: &Path) -> Result<()> {
    let temp_root = std::env::temp_dir();
    let skip_components = if dir.starts_with(&temp_root) {
        temp_root.components().count()
    } else if cfg!(target_os = "macos")
        && (dir.starts_with("/tmp") || dir.starts_with("/var") || dir.starts_with("/etc"))
    {
        2
    } else if dir.is_absolute() {
        1
    } else {
        0
    };

    let mut cur = std::path::PathBuf::new();
    for (idx, comp) in dir.components().enumerate() {
        cur.push(comp);
        if idx < skip_components {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "unsafe intermediate path component `{}` in directory path `{}` (must be a regular directory, not a symlink or non-directory)",
                        cur.display(),
                        dir.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(map_io_path_err(&dir.display().to_string(), e)),
        }
    }
    Ok(())
}

/// Read-only validation of an output regular-file path and its existing ancestors (never creates
/// directories or modifies disk). Checks target path syntax and verifies no existing ancestor
/// component is a symlink or non-directory.
pub(crate) fn validate_output_target_and_ancestors_nofollow(path: &Path) -> Result<()> {
    validate_regular_file_path_syntax(path)?;
    let parent = path_parent_or_dot(path);
    check_no_intermediate_user_symlinks(parent)?;

    let mut probe = parent.to_path_buf();
    loop {
        if probe.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(&probe) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "ancestor `{}` must be a regular directory (not a symlink or non-directory)",
                        probe.display()
                    )));
                }
                return ensure_dir_nofollow(&probe);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !probe.pop() {
                    break;
                }
            }
            Err(e) => return Err(map_io_path_err(&parent.display().to_string(), e)),
        }
    }
    Ok(())
}

pub(crate) fn prepare_output_parent_nofollow(parent: &Path, policy: ParentDirPolicy) -> Result<()> {
    check_no_intermediate_user_symlinks(parent)?;

    match policy {
        ParentDirPolicy::RequireExisting => {
            match fs::symlink_metadata(parent) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(NsepError::UnsafePath(format!(
                        "output parent directory `{}` does not exist; create it first",
                        parent.display()
                    )));
                }
                Err(e) => return Err(map_io_path_err(&parent.display().to_string(), e)),
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(NsepError::UnsafePath(format!(
                            "output parent `{}` must be a regular directory (not a symlink or non-directory)",
                            parent.display()
                        )));
                    }
                }
            }
            ensure_dir_nofollow(parent)
        }
        ParentDirPolicy::CreateSafe { owner_only } => {
            let mut missing: Vec<std::ffi::OsString> = Vec::new();
            let mut probe = parent.to_path_buf();
            let deepest = loop {
                if probe.as_os_str().is_empty() {
                    break std::path::PathBuf::from(".");
                }
                match fs::symlink_metadata(&probe) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(NsepError::UnsafePath(format!(
                                "ancestor `{}` must be a regular directory (not a symlink or non-directory)",
                                probe.display()
                            )));
                        }
                        break probe;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Some(name) = probe.file_name() {
                            if name == "." || name == ".." {
                                return Err(NsepError::UnsafePath(format!(
                                    "invalid directory component `{}` in `{}`",
                                    probe.display(),
                                    parent.display()
                                )));
                            }
                            missing.push(name.to_os_string());
                        }
                        if !probe.pop() {
                            break std::path::PathBuf::from(".");
                        }
                    }
                    Err(e) => return Err(map_io_path_err(&parent.display().to_string(), e)),
                }
            };

            check_no_intermediate_user_symlinks(&deepest)?;
            ensure_dir_nofollow(&deepest)?;

            #[cfg(unix)]
            {
                use rustix::fs::{fchmod, mkdirat, Mode};
                let mut cur = open_dir_nofollow(&deepest)?;
                for seg in missing.into_iter().rev() {
                    let create_mode = if owner_only {
                        Mode::RUSR | Mode::WUSR | Mode::XUSR
                    } else {
                        Mode::from_bits_truncate(0o755)
                    };
                    let mut created = false;
                    match mkdirat(&cur, &seg, create_mode) {
                        Ok(()) => created = true,
                        Err(rustix::io::Errno::EXIST) => {}
                        Err(e) => return Err(map_nofollow_err(&seg.to_string_lossy(), e)),
                    }
                    let next = open_subdir_os_nofollow(&cur, &seg)?;
                    if created && owner_only {
                        fchmod(&next, Mode::RUSR | Mode::WUSR | Mode::XUSR)
                            .map_err(|e| NsepError::Io(e.into()))?;
                    }
                    if created {
                        let _ = rustix::fs::fsync(&cur);
                    }
                    cur = next;
                }
                Ok(())
            }

            #[cfg(not(unix))]
            {
                let _ = owner_only;
                let mut cur_path = deepest;
                for seg in missing.into_iter().rev() {
                    cur_path.push(&seg);
                    match fs::create_dir(&cur_path) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(NsepError::Io(e)),
                    }
                    let meta = fs::symlink_metadata(&cur_path)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(NsepError::UnsafePath(format!(
                            "`{}` must be a regular directory (not a symlink)",
                            cur_path.display()
                        )));
                    }
                }
                Ok(())
            }
        }
    }
}

/// Safely creates or opens a directory hierarchy component-by-component without following
/// symlinks (`0o700` on newly created components on Unix when `owner_only` is `true`).
pub(crate) fn ensure_dir_tree_nofollow(dir: &Path, owner_only: bool) -> Result<()> {
    prepare_output_parent_nofollow(dir, ParentDirPolicy::CreateSafe { owner_only })
}

/// Opens an existing directory, refusing a symlink at the final component (`O_NOFOLLOW` on Unix).
pub(crate) fn open_dir_nofollow(path: &Path) -> Result<File> {
    let desc = path.display().to_string();
    check_no_intermediate_user_symlinks(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| map_io_path_err(&desc, e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(NsepError::UnsafePath(format!(
            "`{}` must be a regular directory (not a symlink)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use rustix::fs::{fstat, open, FileType, Mode, OFlags};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| map_nofollow_err(&desc, e))?;
        let st = fstat(&fd).map_err(|e| NsepError::Io(e.into()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(NsepError::UnsafePath(format!(
                "`{}` is not a regular directory",
                path.display()
            )));
        }
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        // Limitation: non-Unix OS lacks O_NOFOLLOW dirfd semantics; checked symlink_metadata above.
        Err(NsepError::UnsafePath(format!(
            "directory handle opening without O_NOFOLLOW is unsupported on this platform (`{}`)",
            path.display()
        )))
    }
}

/// Opens an immediate child directory under an already-opened directory handle (`openat` + `O_NOFOLLOW`).
#[cfg(unix)]
pub(crate) fn open_subdir_nofollow(parent: &File, component: &str) -> Result<File> {
    open_subdir_os_nofollow(parent, std::ffi::OsStr::new(component))
}

#[cfg(unix)]
pub(crate) fn open_subdir_os_nofollow(parent: &File, component: &std::ffi::OsStr) -> Result<File> {
    use rustix::fs::{fstat, openat, FileType, Mode, OFlags};
    let comp_desc = component.to_string_lossy();
    let fd = openat(
        parent,
        component,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| map_nofollow_err(&comp_desc, e))?;
    let st = fstat(&fd).map_err(|e| NsepError::Io(e.into()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(NsepError::UnsafePath(format!(
            "`{comp_desc}` is not a directory"
        )));
    }
    Ok(File::from(fd))
}

/// Opens a regular file at normalized `rel_posix` under `root_dir`, refusing symlinks at every
/// path component inside `root_dir`.
pub(crate) fn open_regular_file_nofollow(root_dir: &Path, rel_posix: &str) -> Result<File> {
    let normalized = normalize_relative_path(rel_posix)?;
    let segments: Vec<&str> = normalized.split('/').collect();
    let (dirs, file_name) = match segments.split_last() {
        Some((f, d)) => (d, *f),
        None => {
            return Err(NsepError::UnsafePath(
                "empty relative path cannot be opened".to_string(),
            ))
        }
    };

    #[cfg(unix)]
    {
        use rustix::fs::{fstat, openat, FileType, Mode, OFlags};
        let mut cur = open_dir_nofollow(root_dir)?;
        for dir_seg in dirs {
            cur = open_subdir_nofollow(&cur, dir_seg)?;
        }
        let fd = openat(
            &cur,
            file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| map_nofollow_err(&normalized, e))?;
        let st = fstat(&fd).map_err(|e| NsepError::Io(e.into()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(NsepError::UnsafePath(format!(
                "`{normalized}` must be a regular non-symlink file"
            )));
        }
        Ok(File::from(fd))
    }

    #[cfg(not(unix))]
    {
        // Limitation: non-Unix fallback relies on user-space symlink_metadata checks.
        let mut cur_path = root_dir.to_path_buf();
        for dir_seg in dirs {
            cur_path.push(dir_seg);
            let meta = fs::symlink_metadata(&cur_path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "`{}` must be a regular directory (not a symlink)",
                    cur_path.display()
                )));
            }
        }
        cur_path.push(file_name);
        let meta = fs::symlink_metadata(&cur_path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "`{}` must be a regular non-symlink file",
                cur_path.display()
            )));
        }
        Ok(File::open(&cur_path)?)
    }
}

/// Creates a brand-new regular file at normalized `rel_posix` inside `staging_root`,
/// never overwriting existing files and refusing symlinks on every component.
pub(crate) fn create_staged_file_nofollow(staging_root: &Path, rel_posix: &str) -> Result<File> {
    let normalized = normalize_relative_path(rel_posix)?;
    let segments: Vec<&str> = normalized.split('/').collect();
    let (dirs, file_name) = match segments.split_last() {
        Some((f, d)) => (d, *f),
        None => {
            return Err(NsepError::UnsafePath(
                "empty relative path cannot be created".to_string(),
            ))
        }
    };

    #[cfg(unix)]
    {
        use rustix::fs::{fstat, mkdirat, openat, FileType, Mode, OFlags};
        let mut cur = open_dir_nofollow(staging_root)?;
        for dir_seg in dirs {
            if let Err(err) = mkdirat(&cur, *dir_seg, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                if err != rustix::io::Errno::EXIST {
                    return Err(NsepError::Io(err.into()));
                }
            }
            cur = open_subdir_nofollow(&cur, dir_seg)?;
        }
        let fd = openat(
            &cur,
            file_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| map_nofollow_err(&normalized, e))?;
        let st = fstat(&fd).map_err(|e| NsepError::Io(e.into()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(NsepError::UnsafePath(format!(
                "staged destination `{normalized}` is not a regular file"
            )));
        }
        Ok(File::from(fd))
    }

    #[cfg(not(unix))]
    {
        // Limitation: non-Unix fallback uses symlink_metadata + create_new(true).
        let mut cur_path = staging_root.to_path_buf();
        for dir_seg in dirs {
            cur_path.push(dir_seg);
            if !cur_path.exists() {
                fs::create_dir(&cur_path)?;
            }
            let meta = fs::symlink_metadata(&cur_path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "`{}` must be a regular directory (not a symlink)",
                    cur_path.display()
                )));
            }
        }
        cur_path.push(file_name);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&cur_path)?;
        Ok(file)
    }
}

/// Applies restrictive owner-only permissions (`0o700` if executable, `0o600` otherwise) on the
/// open file descriptor.
pub(crate) fn set_staged_file_permissions(file: &File, executable: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use rustix::fs::{fchmod, Mode};
        let mode = if executable {
            Mode::RUSR | Mode::WUSR | Mode::XUSR
        } else {
            Mode::RUSR | Mode::WUSR
        };
        fchmod(file, mode).map_err(|e| NsepError::Io(e.into()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (file, executable);
    }
    Ok(())
}

/// Verifies that `dir` is a regular non-symlink directory with restrictive owner-only permissions
/// (on Unix, `(mode & 0o077) == 0`).
pub(crate) fn verify_private_staging_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(NsepError::UnsafePath(format!(
            "staging directory `{}` must be a regular non-symlink directory",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(NsepError::UnsafePath(format!(
                "staging directory `{}` has overly permissive mode {mode:03o} (expected owner-only)",
                dir.display()
            )));
        }
    }
    Ok(())
}

#[derive(Debug)]
enum PrivateTempDirInner {
    #[cfg(unix)]
    Unix {
        parent_dir: PathBuf,
        entry_name: String,
        path: PathBuf,
        keep: bool,
    },
    #[cfg(not(unix))]
    NonUnix(Option<tempfile::TempDir>),
}

/// Owns a uniquely created private temporary subdirectory inside an already-verified parent
/// directory on the same filesystem.
///
/// On Unix platforms, the directory is created exclusively via `mkdirat(0o700)` inside an
/// `O_NOFOLLOW` parent directory descriptor so it is owner-only from the exact instant of
/// creation even under permissive process umasks such as `0o022`, and removed safely on `Drop`
/// via [`remove_dir_tree_nofollow`].
///
/// Platform limitation: non-Unix targets lack `mkdirat` and POSIX `0o700` directory mode bits
/// and fall back to `tempfile::Builder` inside the verified parent directory.
#[derive(Debug)]
pub(crate) struct PrivateTempDir {
    inner: PrivateTempDirInner,
}

impl PrivateTempDir {
    pub(crate) fn path(&self) -> &Path {
        match &self.inner {
            #[cfg(unix)]
            PrivateTempDirInner::Unix { path, .. } => path,
            #[cfg(not(unix))]
            PrivateTempDirInner::NonUnix(td) => td
                .as_ref()
                .expect("PrivateTempDir accessed after keep")
                .path(),
        }
    }

    pub(crate) fn keep(mut self) -> PathBuf {
        match &mut self.inner {
            #[cfg(unix)]
            PrivateTempDirInner::Unix { path, keep, .. } => {
                *keep = true;
                path.clone()
            }
            #[cfg(not(unix))]
            PrivateTempDirInner::NonUnix(td) => {
                td.take().expect("PrivateTempDir keep called once").keep()
            }
        }
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        match &mut self.inner {
            #[cfg(unix)]
            PrivateTempDirInner::Unix {
                parent_dir,
                entry_name,
                keep,
                ..
            } => {
                if !*keep {
                    let _ = remove_dir_tree_nofollow(parent_dir, entry_name, 64);
                }
            }
            #[cfg(not(unix))]
            PrivateTempDirInner::NonUnix(td) => {
                drop(td.take());
            }
        }
    }
}

/// Creates a unique, private temporary subdirectory named `<prefix><random-hex>` directly inside
/// `parent_dir` on the same filesystem.
///
/// On Unix, opens `parent_dir` with `O_NOFOLLOW`, validates ancestor symlinks, creates the child
/// exclusively with `mkdirat(..., 0o700)` at creation time (immune to permissive `umask` values
/// such as `0o022` and without a `0o755 -> chmod 0o700` race window), and verifies descriptor
/// type and exact `0o700` owner-only permissions.
pub(crate) fn create_private_temp_dir_nofollow(
    parent_dir: &Path,
    prefix: &str,
) -> Result<PrivateTempDir> {
    if prefix.is_empty() || prefix == "." || prefix == ".." || prefix.contains(['/', '\\', '\0']) {
        return Err(NsepError::UnsafePath(format!(
            "invalid temporary directory prefix `{prefix}`"
        )));
    }
    check_no_intermediate_user_symlinks(parent_dir)?;
    ensure_dir_nofollow(parent_dir)?;

    #[cfg(unix)]
    {
        use rustix::fs::{fstat, mkdirat, unlinkat, AtFlags, FileType, Mode};
        let parent_fd = open_dir_nofollow(parent_dir)?;
        let mut entropy = [0u8; 8];
        for _ in 0..64 {
            getrandom::fill(&mut entropy).map_err(|e| {
                NsepError::Io(std::io::Error::other(format!(
                    "getrandom failed generating temporary directory name: {e}"
                )))
            })?;
            let entry_name = format!("{prefix}{}", hex::encode(entropy));
            let candidate_path = parent_dir.join(&entry_name);
            match mkdirat(
                &parent_fd,
                &entry_name,
                Mode::RUSR | Mode::WUSR | Mode::XUSR,
            ) {
                Ok(()) => {}
                Err(rustix::io::Errno::EXIST) => continue,
                Err(e) => {
                    return Err(map_nofollow_err(&candidate_path.display().to_string(), e));
                }
            }

            let child_fd =
                match open_subdir_os_nofollow(&parent_fd, std::ffi::OsStr::new(&entry_name)) {
                    Ok(fd) => fd,
                    Err(err) => {
                        let _ = unlinkat(&parent_fd, &entry_name, AtFlags::REMOVEDIR);
                        return Err(err);
                    }
                };
            let st = match fstat(&child_fd) {
                Ok(st) => st,
                Err(e) => {
                    let _ = unlinkat(&parent_fd, &entry_name, AtFlags::REMOVEDIR);
                    return Err(NsepError::Io(e.into()));
                }
            };
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                return Err(NsepError::UnsafePath(format!(
                    "created temporary staging entry `{}` is not a regular directory",
                    candidate_path.display()
                )));
            }
            let mode = st.st_mode & 0o777;
            if mode != 0o700 {
                let _ = unlinkat(&parent_fd, &entry_name, AtFlags::REMOVEDIR);
                return Err(NsepError::UnsafePath(format!(
                    "created temporary staging directory `{}` has unexpected mode {mode:03o} (expected 700)",
                    candidate_path.display()
                )));
            }
            drop(child_fd);
            verify_private_staging_dir(&candidate_path)?;
            return Ok(PrivateTempDir {
                inner: PrivateTempDirInner::Unix {
                    parent_dir: parent_dir.to_path_buf(),
                    entry_name,
                    path: candidate_path,
                    keep: false,
                },
            });
        }
        Err(NsepError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "exhausted attempts creating unique temporary directory under `{}`",
                parent_dir.display()
            ),
        )))
    }

    #[cfg(not(unix))]
    {
        // Limitation: non-Unix targets lack `mkdirat` and POSIX `0o700` mode enforcement.
        let td = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(parent_dir)?;
        Ok(PrivateTempDir {
            inner: PrivateTempDirInner::NonUnix(Some(td)),
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct StreamStats {
    pub chunks_read: u64,
    pub total_bytes: u64,
    pub max_chunk_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoundedReadKind {
    ManifestCbor,
    DsseEnvelope,
    TrustStore,
    EnterpriseApproval,
    UsageReceipt,
    LedgerMetadata,
    PendingRecord,
    PendingExport,
    AntiRollbackState,
    ActiveDeployment,
    PendingActivation,
    ImportedCapsuleRecord,
    EnclaveIdentity,
    SbomJson,
    PolicyBundle,
    VulnerabilityFeed,
    AssuranceEvidence,
    EnclaveConfig,
    TufMetadata,
    TufTxJournal,
}

fn wrap_bounded_read_error(kind: BoundedReadKind, msg: String) -> NsepError {
    match kind {
        BoundedReadKind::ManifestCbor => NsepError::InvalidManifest(msg),
        BoundedReadKind::DsseEnvelope => NsepError::Dsse(msg),
        BoundedReadKind::TrustStore | BoundedReadKind::EnclaveIdentity => {
            NsepError::TrustViolation(msg)
        }
        BoundedReadKind::EnterpriseApproval => NsepError::ApprovalRequired(msg),
        BoundedReadKind::UsageReceipt
        | BoundedReadKind::LedgerMetadata
        | BoundedReadKind::PendingRecord
        | BoundedReadKind::PendingExport => NsepError::MeteringError(msg),
        BoundedReadKind::AntiRollbackState => NsepError::AntiRollbackViolation(msg),
        BoundedReadKind::ActiveDeployment | BoundedReadKind::PendingActivation => {
            NsepError::RuntimeError(msg)
        }
        BoundedReadKind::ImportedCapsuleRecord => NsepError::IntegrityFailure(msg),
        BoundedReadKind::SbomJson => NsepError::SupplyChainError(msg),
        BoundedReadKind::PolicyBundle | BoundedReadKind::EnclaveConfig => {
            NsepError::PolicyError(msg)
        }
        BoundedReadKind::VulnerabilityFeed => NsepError::VulnerabilityError(msg),
        BoundedReadKind::AssuranceEvidence => NsepError::AssuranceError(msg),
        BoundedReadKind::TufMetadata | BoundedReadKind::TufTxJournal => NsepError::TufInvalid(msg),
    }
}

fn bounded_oversized_error(kind: BoundedReadKind, path_desc: &str, max_bytes: usize) -> NsepError {
    let label = match kind {
        BoundedReadKind::ManifestCbor => "manifest.cbor",
        BoundedReadKind::DsseEnvelope => "DSSE envelope",
        BoundedReadKind::TrustStore => "TrustStore JSON",
        BoundedReadKind::EnterpriseApproval => "enterprise approval",
        BoundedReadKind::UsageReceipt => "usage receipt",
        BoundedReadKind::LedgerMetadata => "scoped ledger metadata",
        BoundedReadKind::PendingRecord => "pending usage record",
        BoundedReadKind::PendingExport => "pending export journal",
        BoundedReadKind::AntiRollbackState => "anti-rollback state",
        BoundedReadKind::ActiveDeployment => "active deployment record",
        BoundedReadKind::PendingActivation => "pending activation journal",
        BoundedReadKind::ImportedCapsuleRecord => "imported capsule inventory record",
        BoundedReadKind::EnclaveIdentity => "enclave instance identity record",
        BoundedReadKind::SbomJson => "supply-chain SBOM JSON",
        BoundedReadKind::PolicyBundle => "enterprise policy bundle",
        BoundedReadKind::VulnerabilityFeed => "offline vulnerability feed",
        BoundedReadKind::AssuranceEvidence => "enterprise assurance evidence bundle",
        BoundedReadKind::EnclaveConfig => "enclave policy configuration",
        BoundedReadKind::TufMetadata => "TUF repository metadata",
        BoundedReadKind::TufTxJournal => "TUF transaction journal",
    };
    let msg = format!("{label} `{path_desc}` exceeds maximum allowed size ({max_bytes} bytes)");
    wrap_bounded_read_error(kind, msg)
}

fn concurrent_growth_error(kind: BoundedReadKind, path_desc: &str) -> NsepError {
    let msg = format!(
        "metadata file `{path_desc}` changed size concurrently while being read cleanly within bounds"
    );
    wrap_bounded_read_error(kind, msg)
}

/// Reads at most `max_bytes` from `reader` using `Read::take(max_bytes + 1)` so growing or
/// oversized streams never trigger unbounded memory allocation.
pub(crate) fn read_bounded_from_reader<R: Read>(
    reader: R,
    path_desc: &str,
    max_bytes: usize,
    initial_len_hint: Option<u64>,
    kind: BoundedReadKind,
) -> Result<Vec<u8>> {
    if let Some(len) = initial_len_hint {
        if len > max_bytes as u64 {
            return Err(bounded_oversized_error(kind, path_desc, max_bytes));
        }
    }
    let limit_plus_one = (max_bytes as u64)
        .checked_add(1)
        .ok_or_else(|| NsepError::InvalidManifest("metadata size limit overflow".to_string()))?;
    let cap = initial_len_hint
        .unwrap_or(0)
        .min(max_bytes as u64)
        .min(STREAM_CHUNK_SIZE_BYTES as u64) as usize;
    let mut buf = Vec::with_capacity(cap);
    reader.take(limit_plus_one).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(bounded_oversized_error(kind, path_desc, max_bytes));
    }
    Ok(buf)
}

/// Reads up to `max_bytes` from an already-opened regular `file`, verifying both initial
/// descriptor length and post-EOF descriptor length so mid-read growth fails closed.
pub(crate) fn read_bounded_opened_file(
    file: &File,
    path_desc: &str,
    max_bytes: usize,
    kind: BoundedReadKind,
) -> Result<Vec<u8>> {
    let initial_len = file.metadata()?.len();
    let buf = read_bounded_from_reader(file, path_desc, max_bytes, Some(initial_len), kind)?;
    let final_len = file.metadata()?.len();
    if final_len > max_bytes as u64 {
        return Err(bounded_oversized_error(kind, path_desc, max_bytes));
    }
    if final_len != buf.len() as u64 {
        return Err(concurrent_growth_error(kind, path_desc));
    }
    Ok(buf)
}

/// Safely opens a regular non-symlink file and reads up to `max_bytes` using `File::take`,
/// verifying both descriptor size before read and descriptor size after EOF to catch files that
/// grow mid-read.
pub(crate) fn read_bounded_regular_file_nofollow(
    path: &Path,
    max_bytes: usize,
    kind: BoundedReadKind,
) -> Result<Vec<u8>> {
    let file = open_regular_file_path_nofollow(path)?;
    let desc = path.display().to_string();
    read_bounded_opened_file(&file, &desc, max_bytes, kind)
}

pub(crate) fn read_optional_bounded_regular_file_nofollow(
    path: &Path,
    max_bytes: usize,
    kind: BoundedReadKind,
) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "path `{}` must be a regular non-symlink file",
                    path.display()
                )));
            }
            Ok(Some(read_bounded_regular_file_nofollow(
                path, max_bytes, kind,
            )?))
        }
    }
}

/// Streams bytes from an already-opened regular file `file` using `chunk_size` chunks and
/// returns `(byte_len, sha256_hex, stream_stats)`.
pub(crate) fn hash_opened_file_chunked(
    file: &mut File,
    chunk_size: usize,
) -> Result<(u64, String, StreamStats)> {
    if chunk_size == 0 || chunk_size > 1024 * 1024 {
        return Err(NsepError::IntegrityFailure(format!(
            "invalid streaming chunk size {chunk_size}"
        )));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; chunk_size];
    let mut stats = StreamStats::default();
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        stats.chunks_read = stats
            .chunks_read
            .checked_add(1)
            .ok_or_else(|| NsepError::IntegrityFailure("chunk count overflow".to_string()))?;
        stats.total_bytes = stats
            .total_bytes
            .checked_add(n as u64)
            .ok_or_else(|| NsepError::IntegrityFailure("file size overflow".to_string()))?;
        stats.max_chunk_bytes = stats.max_chunk_bytes.max(n);
    }
    Ok((stats.total_bytes, hex::encode(hasher.finalize()), stats))
}

/// Streams bytes from an already-opened regular file `file` and returns `(byte_len, sha256_hex)`.
pub(crate) fn hash_opened_file(file: &mut File) -> Result<(u64, String)> {
    let (len, digest, _stats) = hash_opened_file_chunked(file, STREAM_CHUNK_SIZE_BYTES)?;
    Ok((len, digest))
}

#[cfg(test)]
pub(crate) type AfterChunkHook<'a> = &'a dyn Fn(u64);

/// Streams a source payload file in fixed-size chunks through SHA-256 into a newly-created
/// temporary file inside `payload_sha_dir`, verifies source stability & destination readback,
/// and atomically publishes `payload/sha256/<digest>` via no-clobber or verified reuse.
pub(crate) fn stream_package_payload_nofollow(
    src_path: &Path,
    payload_sha_dir: &Path,
    logical_path: &str,
    limits: &ResourceLimits,
    current_total_bytes: u64,
    #[cfg(test)] after_first_chunk: Option<AfterChunkHook<'_>>,
) -> Result<(u64, String, StreamStats)> {
    limits.validate()?;
    ensure_dir_nofollow(payload_sha_dir)?;

    let mut src_file = open_regular_file_path_nofollow(src_path)?;
    let initial_len = src_file.metadata()?.len();
    validate_single_payload_size(
        initial_len,
        limits.max_capsule_payload_file_bytes,
        logical_path,
    )?;
    let _ = checked_accumulate_payload_bytes(
        current_total_bytes,
        initial_len,
        limits.max_capsule_total_bytes,
        logical_path,
    )?;

    let mut tmp = tempfile::Builder::new()
        .prefix(".pkg-tmp-")
        .tempfile_in(payload_sha_dir)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; limits.stream_chunk_size_bytes];
    let mut stats = StreamStats::default();

    loop {
        let n = src_file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        stats.chunks_read = stats
            .chunks_read
            .checked_add(1)
            .ok_or_else(|| NsepError::IntegrityFailure("chunk count overflow".to_string()))?;
        stats.max_chunk_bytes = stats.max_chunk_bytes.max(n);
        stats.total_bytes = stats
            .total_bytes
            .checked_add(n as u64)
            .ok_or_else(|| NsepError::IntegrityFailure("payload size overflow".to_string()))?;

        validate_single_payload_size(
            stats.total_bytes,
            limits.max_capsule_payload_file_bytes,
            logical_path,
        )?;
        let _ = checked_accumulate_payload_bytes(
            current_total_bytes,
            stats.total_bytes,
            limits.max_capsule_total_bytes,
            logical_path,
        )?;

        tmp.as_file_mut().write_all(&buf[..n])?;
        hasher.update(&buf[..n]);

        #[cfg(test)]
        if let Some(hook) = after_first_chunk {
            hook(stats.chunks_read);
        }
    }

    tmp.as_file().flush()?;
    tmp.as_file().sync_all()?;

    let final_src_len = src_file.metadata()?.len();
    if final_src_len != initial_len || final_src_len != stats.total_bytes {
        return Err(NsepError::IntegrityFailure(format!(
            "source payload `{logical_path}` changed size during packaging: initial={initial_len}, streamed={}, final={final_src_len}",
            stats.total_bytes
        )));
    }

    let expected_digest = hex::encode(hasher.finalize());
    let (readback_len, readback_digest, _) =
        hash_opened_file_chunked(tmp.as_file_mut(), limits.stream_chunk_size_bytes)?;
    if readback_len != stats.total_bytes || readback_digest != expected_digest {
        return Err(NsepError::IntegrityFailure(format!(
            "temporary staged payload `{logical_path}` readback mismatch"
        )));
    }

    #[cfg(unix)]
    {
        use rustix::fs::{fchmod, Mode};
        fchmod(
            tmp.as_file(),
            Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
        )
        .map_err(|e| NsepError::Io(e.into()))?;
    }

    let dest_path = payload_sha_dir.join(&expected_digest);
    match fs::symlink_metadata(&dest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing non-regular or symlink content-addressed blob `{}`",
                    dest_path.display()
                )));
            }
            let mut existing = open_regular_file_path_nofollow(&dest_path)?;
            let (existing_len, existing_digest, _) =
                hash_opened_file_chunked(&mut existing, limits.stream_chunk_size_bytes)?;
            if existing_len != stats.total_bytes || existing_digest != expected_digest {
                return Err(NsepError::IntegrityFailure(format!(
                    "existing content-addressed blob `{}` failed verification (expected ({}, {expected_digest}), got ({existing_len}, {existing_digest})); refusing overwrite",
                    dest_path.display(),
                    stats.total_bytes
                )));
            }
            // Drop `tmp` cleanly so only this call's temp file is removed; verified blob reused.
            return Ok((stats.total_bytes, expected_digest, stats));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(NsepError::Io(e)),
    }

    match tmp.persist_noclobber(&dest_path) {
        Ok(_) => {
            sync_dir_nofollow(payload_sha_dir)?;
            Ok((stats.total_bytes, expected_digest, stats))
        }
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            // Concurrent/duplicate publication: verify existing target matches before reusing.
            let mut existing = open_regular_file_path_nofollow(&dest_path)?;
            let (existing_len, existing_digest, _) =
                hash_opened_file_chunked(&mut existing, limits.stream_chunk_size_bytes)?;
            if existing_len != stats.total_bytes || existing_digest != expected_digest {
                return Err(NsepError::IntegrityFailure(format!(
                    "existing content-addressed blob `{}` failed verification; refusing overwrite",
                    dest_path.display()
                )));
            }
            Ok((stats.total_bytes, expected_digest, stats))
        }
        Err(e) => Err(NsepError::Io(e.error)),
    }
}

/// Streams a verified source regular file in fixed chunks into an atomic replacement temp file at `target`,
/// verifying total byte count & SHA-256 readback before persisting.
pub(crate) fn stream_copy_regular_to_atomic_replace_nofollow(
    src_path: &Path,
    target: &Path,
    expected_bytes: Option<u64>,
    chunk_size: usize,
) -> Result<(u64, String)> {
    if chunk_size == 0 || chunk_size > 1024 * 1024 {
        return Err(NsepError::IntegrityFailure(format!(
            "invalid streaming chunk size {chunk_size}"
        )));
    }
    validate_regular_file_path_syntax(target)?;
    let parent = path_parent_or_dot(target);
    prepare_output_parent_nofollow(parent, ParentDirPolicy::CreateSafe { owner_only: false })?;

    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "refusing atomic replacement of symlink or non-regular path `{}`",
                target.display()
            )));
        }
    }

    let mut src = open_regular_file_path_nofollow(src_path)?;
    let initial_len = src.metadata()?.len();
    if let Some(exp) = expected_bytes {
        if initial_len != exp {
            return Err(NsepError::IntegrityFailure(format!(
                "source `{}` size mismatch before streaming copy: expected {exp}, actual {initial_len}",
                src_path.display()
            )));
        }
    }

    let mut tmp = tempfile::Builder::new()
        .prefix(".tmp-")
        .tempfile_in(parent)?;
    let mut buf = vec![0u8; chunk_size];
    let mut hasher = Sha256::new();
    let mut written = 0u64;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        tmp.as_file_mut().write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        written = written
            .checked_add(n as u64)
            .ok_or_else(|| NsepError::IntegrityFailure("copied size overflow".to_string()))?;
    }
    tmp.as_file().flush()?;
    tmp.as_file().sync_all()?;

    let final_src_len = src.metadata()?.len();
    if final_src_len != initial_len || final_src_len != written {
        return Err(NsepError::IntegrityFailure(format!(
            "source `{}` changed size during streaming copy",
            src_path.display()
        )));
    }
    let digest = hex::encode(hasher.finalize());
    let (rb_len, rb_digest, _) = hash_opened_file_chunked(tmp.as_file_mut(), chunk_size)?;
    if rb_len != written || rb_digest != digest {
        return Err(NsepError::IntegrityFailure(format!(
            "temporary file readback verification failed for `{}`",
            target.display()
        )));
    }

    tmp.persist(target).map_err(|e| NsepError::Io(e.error))?;
    sync_dir_nofollow(parent)?;
    Ok((written, digest))
}

pub(crate) type WriteCorruptionHook<'a> = &'a dyn Fn(&mut [u8]);

pub(crate) fn stream_copy_and_verify_with_hook(
    src: &mut File,
    dst: &mut File,
    expected_size: u64,
    expected_sha256: &str,
    logical_path: &str,
    write_hook: Option<WriteCorruptionHook<'_>>,
) -> Result<()> {
    let src_len = src.metadata()?.len();
    if src_len != expected_size {
        return Err(NsepError::IntegrityFailure(format!(
            "source payload `{logical_path}` size mismatch: expected {expected_size}, actual {src_len}"
        )));
    }

    let mut copy_hasher = Sha256::new();
    let mut buf = [0u8; STREAM_CHUNK_SIZE_BYTES];
    let mut written_total = 0u64;

    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &mut buf[..n];
        if let Some(hook) = write_hook {
            hook(slice);
        }
        dst.write_all(slice)?;
        copy_hasher.update(slice);
        written_total = written_total
            .checked_add(n as u64)
            .ok_or_else(|| NsepError::IntegrityFailure("copied size overflow".to_string()))?;
    }
    dst.flush()?;
    dst.sync_all()?;

    let final_src_len = src.metadata()?.len();
    if final_src_len != expected_size || written_total != expected_size {
        return Err(NsepError::IntegrityFailure(format!(
            "staged payload `{logical_path}` byte count mismatch: expected {expected_size}, wrote {written_total}, source_final {final_src_len}"
        )));
    }
    let copy_digest = hex::encode(copy_hasher.finalize());
    if copy_digest != expected_sha256 {
        return Err(NsepError::IntegrityFailure(format!(
            "staged payload `{logical_path}` SHA-256 mismatch during copy: expected {expected_sha256}, actual {copy_digest}"
        )));
    }

    // Re-read and verify the actual destination file contents through the same descriptor.
    let dst_len = dst.metadata()?.len();
    if dst_len != expected_size {
        return Err(NsepError::IntegrityFailure(format!(
            "staged destination `{logical_path}` file size mismatch: expected {expected_size}, actual {dst_len}"
        )));
    }
    let (readback_len, readback_digest) = hash_opened_file(dst)?;
    if readback_len != expected_size || readback_digest != expected_sha256 {
        return Err(NsepError::IntegrityFailure(format!(
            "staged destination `{logical_path}` verification mismatch: expected ({expected_size}, {expected_sha256}), got ({readback_len}, {readback_digest})"
        )));
    }

    Ok(())
}

/// Atomically creates a brand-new private key file without following symlinks or overwriting
/// existing files (`openat` + `O_CREAT | O_EXCL | O_NOFOLLOW` + `0o600` on Unix).
///
/// Platform limitation: non-Unix platforms lack kernel `openat` + `O_NOFOLLOW` and POSIX `0o600`
/// mode enforcement; they fall back to `OpenOptions::create_new(true)` after rejecting symlinks
/// via `symlink_metadata`.
pub(crate) fn create_private_key_file(path: &Path) -> Result<File> {
    if path.as_os_str().is_empty() {
        return Err(NsepError::KeyError(
            "key file path must not be empty".to_string(),
        ));
    }
    validate_regular_file_path_syntax(path)?;

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing to follow or overwrite symlink at `{}`",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing to create key over non-regular object at `{}`",
                    path.display()
                )));
            }
            return Err(NsepError::KeyError(format!(
                "refusing to overwrite existing key file `{}`",
                path.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(map_io_path_err(&path.display().to_string(), err)),
    }

    let parent = path_parent_or_dot(path);
    prepare_output_parent_nofollow(parent, ParentDirPolicy::CreateSafe { owner_only: true })?;
    let file_name = path.file_name().ok_or_else(|| {
        NsepError::UnsafePath(format!(
            "path `{}` must name a regular file",
            path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use rustix::fs::{fchmod, fstat, openat, FileType, Mode, OFlags};
        use rustix::io::Errno;
        use std::os::unix::fs::PermissionsExt;

        let parent_fd = open_dir_nofollow(parent)?;
        let fd = openat(
            &parent_fd,
            file_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| {
            if e == Errno::EXIST {
                NsepError::KeyError(format!(
                    "refusing to overwrite existing key file `{}`",
                    path.display()
                ))
            } else {
                map_nofollow_err(&path.display().to_string(), e)
            }
        })?;
        let st = fstat(&fd).map_err(|e| NsepError::Io(e.into()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(NsepError::UnsafePath(format!(
                "created key path `{}` is not a regular file",
                path.display()
            )));
        }
        let file = File::from(fd);

        // Enforce exact 0o600 on the open descriptor regardless of process umask.
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode != 0o600 {
            fchmod(&file, Mode::RUSR | Mode::WUSR).map_err(|e| NsepError::Io(e.into()))?;
        }
        Ok(file)
    }

    #[cfg(not(unix))]
    {
        let _ = file_name;
        // Limitation: non-Unix OS lacks POSIX 0o600 permission bits; create_new prevents overwrite.
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    NsepError::KeyError(format!(
                        "refusing to overwrite existing key file `{}`",
                        path.display()
                    ))
                } else {
                    NsepError::Io(e)
                }
            })
    }
}

/// Opens an existing regular file by full `path` without following a symlink at the final
/// component (`O_NOFOLLOW` on Unix).
pub(crate) fn open_regular_file_path_nofollow(path: &Path) -> Result<File> {
    open_regular_file_with_flags_nofollow(path, false)
}

/// Opens an existing regular file for read-write access without following a symlink (`O_NOFOLLOW`).
pub(crate) fn open_regular_file_rw_nofollow(path: &Path) -> Result<File> {
    open_regular_file_with_flags_nofollow(path, true)
}

fn open_regular_file_with_flags_nofollow(path: &Path, writable: bool) -> Result<File> {
    validate_regular_file_path_syntax(path)?;
    let parent = path_parent_or_dot(path);
    check_no_intermediate_user_symlinks(parent)?;
    let desc = path.display().to_string();
    let meta = fs::symlink_metadata(path).map_err(|e| map_io_path_err(&desc, e))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(NsepError::UnsafePath(format!(
            "path `{}` must be a regular non-symlink file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use rustix::fs::{fstat, open, FileType, Mode, OFlags};
        let access = if writable {
            OFlags::RDWR
        } else {
            OFlags::RDONLY
        };
        let fd = open(
            path,
            access | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| map_nofollow_err(&desc, e))?;
        let st = fstat(&fd).map_err(|e| NsepError::Io(e.into()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(NsepError::UnsafePath(format!(
                "path `{}` is not a regular file",
                path.display()
            )));
        }
        Ok(File::from(fd))
    }

    #[cfg(not(unix))]
    {
        // Limitation: non-Unix fallback relies on user-space symlink_metadata checks.
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        if writable {
            opts.write(true);
        }
        Ok(opts.open(path)?)
    }
}

/// Opens (or creates) a regular file for append-only writing without following symlinks (`O_NOFOLLOW`).
pub(crate) fn open_or_create_append_file_nofollow(path: &Path) -> Result<File> {
    validate_regular_file_path_syntax(path)?;
    let parent = path_parent_or_dot(path);
    prepare_output_parent_nofollow(parent, ParentDirPolicy::CreateSafe { owner_only: false })?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "path `{}` must be a regular non-symlink file",
                path.display()
            )));
        }
    }

    #[cfg(unix)]
    {
        use rustix::fs::{fstat, open, FileType, Mode, OFlags};
        let desc = path.display().to_string();
        let fd = open(
            path,
            OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| map_nofollow_err(&desc, e))?;
        let st = fstat(&fd).map_err(|e| NsepError::Io(e.into()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(NsepError::UnsafePath(format!(
                "path `{}` is not a regular file",
                path.display()
            )));
        }
        Ok(File::from(fd))
    }

    #[cfg(not(unix))]
    {
        // Limitation: non-Unix fallback relies on user-space symlink_metadata checks.
        Ok(fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?)
    }
}

/// Synchronizes directory metadata after atomic file creation/rename on supported Unix platforms.
///
/// Platform limitation: non-Unix platforms do not expose portable directory `fsync`; this call is
/// a documented no-op on non-Unix targets.
pub(crate) fn sync_dir_nofollow(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir_path = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        let dir_file = open_dir_nofollow(dir_path)?;
        rustix::fs::fsync(&dir_file).map_err(|e| NsepError::Io(e.into()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Centralized atomic output publisher enforcing explicit parent-dir, replacement, and
/// visibility/permission policies across OORT CLI and control-plane files.
pub(crate) fn write_output_bytes_with_policy(
    target: &Path,
    bytes: &[u8],
    parent_policy: ParentDirPolicy,
    replace_policy: OutputReplacePolicy,
    visibility: OutputVisibility,
) -> Result<()> {
    validate_output_target_and_ancestors_nofollow(target)?;

    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing write to symlink or non-regular path `{}`",
                    target.display()
                )));
            }
            if replace_policy == OutputReplacePolicy::NoClobber {
                return Err(NsepError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("target `{}` already exists", target.display()),
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(map_io_path_err(&target.display().to_string(), err)),
    }

    let parent = path_parent_or_dot(target);
    prepare_output_parent_nofollow(parent, parent_policy)?;

    let mut tmp = tempfile::Builder::new()
        .prefix(".tmp-")
        .tempfile_in(parent)?;
    tmp.as_file_mut().write_all(bytes)?;
    tmp.as_file().flush()?;
    tmp.as_file().sync_all()?;

    #[cfg(unix)]
    {
        use rustix::fs::{fchmod, Mode};
        let mode = match visibility {
            OutputVisibility::PrivateOwnerOnly => Mode::RUSR | Mode::WUSR,
            OutputVisibility::PublicReadable => Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
        };
        fchmod(tmp.as_file(), mode).map_err(|e| NsepError::Io(e.into()))?;
    }
    #[cfg(not(unix))]
    let _ = visibility;

    match replace_policy {
        OutputReplacePolicy::NoClobber => {
            tmp.persist_noclobber(target)
                .map_err(|e| NsepError::Io(e.error))?;
        }
        OutputReplacePolicy::ReplaceExistingAtomic => {
            tmp.persist(target).map_err(|e| NsepError::Io(e.error))?;
        }
    }
    sync_dir_nofollow(parent)?;
    Ok(())
}

/// Atomically writes `bytes` to a unique temporary file in `target`'s parent directory, flushes and
/// `sync_all()`s it, atomically replaces `target`, and syncs the parent directory (on Unix).
///
/// Never follows symlinks at `target` or its parent directory, and uses an unpredictable temp file
/// created exclusively (`O_CREAT | O_EXCL`). Only the temporary file created by this call is cleaned
/// up if an error occurs.
pub(crate) fn write_atomic_replace_nofollow(target: &Path, bytes: &[u8]) -> Result<()> {
    write_output_bytes_with_policy(
        target,
        bytes,
        ParentDirPolicy::CreateSafe { owner_only: false },
        OutputReplacePolicy::ReplaceExistingAtomic,
        OutputVisibility::PrivateOwnerOnly,
    )
}

/// Atomically replaces `target` while enforcing owner-only `0o600` permissions on Unix
/// prior to committing the rename (used for private key rotation).
pub(crate) fn write_atomic_private_replace_nofollow(target: &Path, bytes: &[u8]) -> Result<()> {
    write_output_bytes_with_policy(
        target,
        bytes,
        ParentDirPolicy::RequireExisting,
        OutputReplacePolicy::ReplaceExistingAtomic,
        OutputVisibility::PrivateOwnerOnly,
    )
}

/// Atomically publishes `bytes` to `target` without clobbering any existing file or symlink.
pub(crate) fn write_atomic_noclobber_nofollow(
    target: &Path,
    bytes: &[u8],
    world_readable: bool,
) -> Result<()> {
    let visibility = if world_readable {
        OutputVisibility::PublicReadable
    } else {
        OutputVisibility::PrivateOwnerOnly
    };
    write_output_bytes_with_policy(
        target,
        bytes,
        ParentDirPolicy::CreateSafe { owner_only: false },
        OutputReplacePolicy::NoClobber,
        visibility,
    )
}

/// Atomically publishes public metadata/exports using symlink-safe ancestor checks (creating
/// missing parent components without following symlinks when needed), applying `0o644` permissions
/// on Unix and either refusing existing targets (`allow_overwrite == false`) or replacing them
/// atomically (`allow_overwrite == true`).
pub(crate) fn write_public_export_nofollow(
    target: &Path,
    bytes: &[u8],
    allow_overwrite: bool,
) -> Result<()> {
    let replace_policy = if allow_overwrite {
        OutputReplacePolicy::ReplaceExistingAtomic
    } else {
        OutputReplacePolicy::NoClobber
    };
    write_output_bytes_with_policy(
        target,
        bytes,
        ParentDirPolicy::CreateSafe { owner_only: false },
        replace_policy,
        OutputVisibility::PublicReadable,
    )
}

/// Ensures `dir` exists as a regular non-symlink directory; when newly created, sets owner-only
/// permissions (`0o700` on Unix) and syncs parent directories without following symlinks.
pub(crate) fn ensure_private_dir_nofollow(dir: &Path) -> Result<()> {
    ensure_dir_tree_nofollow(dir, true)?;
    ensure_dir_nofollow(dir)
}

#[cfg(unix)]
pub(crate) fn set_dir_public_readable_nofollow(dir: &Path) -> Result<()> {
    use rustix::fs::{fchmod, Mode};
    let handle = open_dir_nofollow(dir)?;
    fchmod(&handle, Mode::from_bits_truncate(0o755)).map_err(|e| NsepError::Io(e.into()))?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn set_dir_public_readable_nofollow(dir: &Path) -> Result<()> {
    let _ = ensure_dir_nofollow(dir)?;
    Ok(())
}

/// Atomically publishes `staged_dir` to `final_dir` within the same regular non-symlink parent
/// directory without clobbering any existing file, symlink, or directory.
///
/// On Linux/Android/Apple/BSD/Redox kernels supporting `RENAME_NOREPLACE`, uses
/// `rustix::fs::renameat_with` on open parent directory descriptors for atomic no-clobber
/// publication; elsewhere (or when the filesystem returns `ENOSYS`/`EINVAL`/`ENOTSUP`) falls
/// back to verifying `symlink_metadata(final_dir)` is `NotFound` immediately before `renameat`/
/// `fs::rename`, followed by syncing the parent directory on Unix.
pub(crate) fn publish_dir_noclobber_nofollow(staged_dir: &Path, final_dir: &Path) -> Result<()> {
    let parent = final_dir.parent().ok_or_else(|| {
        NsepError::UnsafePath(format!(
            "destination `{}` must have a parent directory",
            final_dir.display()
        ))
    })?;
    if staged_dir.parent() != Some(parent) {
        return Err(NsepError::UnsafePath(format!(
            "staged dir `{}` and destination `{}` must share the same parent directory",
            staged_dir.display(),
            final_dir.display()
        )));
    }
    let stage_name = staged_dir.file_name().ok_or_else(|| {
        NsepError::UnsafePath(format!(
            "invalid staged directory `{}`",
            staged_dir.display()
        ))
    })?;
    let dest_name = final_dir.file_name().ok_or_else(|| {
        NsepError::UnsafePath(format!(
            "invalid destination directory `{}`",
            final_dir.display()
        ))
    })?;

    ensure_dir_nofollow(parent)?;
    ensure_dir_nofollow(staged_dir)?;

    #[cfg(unix)]
    {
        let parent_fd = open_dir_nofollow(parent)?;

        #[cfg(any(
            target_os = "android",
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "watchos",
            target_os = "redox",
        ))]
        {
            use rustix::fs::{renameat_with, RenameFlags};
            use rustix::io::Errno;
            match renameat_with(
                &parent_fd,
                stage_name,
                &parent_fd,
                dest_name,
                RenameFlags::NOREPLACE,
            ) {
                Ok(()) => {
                    sync_dir_nofollow(parent)?;
                    return Ok(());
                }
                Err(Errno::EXIST) => {
                    return Err(NsepError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("destination `{}` already exists", final_dir.display()),
                    )));
                }
                Err(Errno::NOSYS | Errno::INVAL | Errno::NOTSUP) => {}
                Err(e) => return Err(NsepError::Io(e.into())),
            }
        }

        // Fallback for Unix targets/filesystems without RENAME_NOREPLACE: verify target absence
        // first, then issue same-dirfd `renameat`.
        match fs::symlink_metadata(final_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(NsepError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("destination `{}` already exists", final_dir.display()),
                )));
            }
            Err(e) => return Err(NsepError::Io(e)),
        }
        rustix::fs::renameat(&parent_fd, stage_name, &parent_fd, dest_name)
            .map_err(|e| NsepError::Io(e.into()))?;
        sync_dir_nofollow(parent)?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (stage_name, dest_name);
        match fs::symlink_metadata(final_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(NsepError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("destination `{}` already exists", final_dir.display()),
                )));
            }
            Err(e) => return Err(NsepError::Io(e)),
        }
        fs::rename(staged_dir, final_dir)?;
        Ok(())
    }
}

/// Safely removes a regular non-symlink file if present and syncs its parent directory on Unix.
pub(crate) fn remove_regular_file_nofollow(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Err(NsepError::UnsafePath(format!(
            "path `{}` has no parent directory",
            path.display()
        )));
    };
    let parent_ref = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing removal of symlink or non-regular path `{}`",
                    path.display()
                )));
            }
            #[cfg(unix)]
            {
                use rustix::fs::{fsync, statat, unlinkat, AtFlags, FileType};
                let dir_fd = open_dir_nofollow(parent_ref)?;
                let name = path.file_name().ok_or_else(|| {
                    NsepError::UnsafePath(format!("path `{}` has no filename", path.display()))
                })?;
                match statat(&dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => {
                        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                            return Err(NsepError::UnsafePath(format!(
                                "refusing removal of symlink or non-regular path `{}`",
                                path.display()
                            )));
                        }
                    }
                    Err(rustix::io::Errno::NOENT) => return Ok(()),
                    Err(e) => return Err(map_nofollow_err(&path.display().to_string(), e)),
                }
                match unlinkat(&dir_fd, name, AtFlags::empty()) {
                    Ok(()) => {}
                    Err(rustix::io::Errno::NOENT) => return Ok(()),
                    Err(e) => return Err(map_nofollow_err(&path.display().to_string(), e)),
                }
                fsync(&dir_fd).map_err(|e| NsepError::Io(e.into()))?;
            }
            #[cfg(not(unix))]
            {
                ensure_dir_nofollow(parent_ref)?;
                fs::remove_file(path)?;
            }
            Ok(())
        }
    }
}

/// Safely removes a single-component temporary subdirectory tree inside an already-verified
/// `parent_dir` without following symlinks or crossing mount/parent boundaries.
///
/// Rejects symlinks and non-regular/non-directory filesystem objects inside the tree rather than
/// performing unchecked recursive deletion.
pub(crate) fn remove_dir_tree_nofollow(
    parent_dir: &Path,
    entry_name: &str,
    max_depth: usize,
) -> Result<()> {
    if entry_name.is_empty()
        || entry_name == "."
        || entry_name == ".."
        || entry_name.contains(['/', '\\', '\0'])
    {
        return Err(NsepError::UnsafePath(format!(
            "refusing invalid cleanup directory component `{entry_name}`"
        )));
    }
    let target = parent_dir.join(entry_name);

    #[cfg(unix)]
    {
        use rustix::fs::{fsync, openat, statat, unlinkat, AtFlags, FileType, OFlags};

        fn clean_subdir_unix(
            parent_fd: &File,
            dir_path: &Path,
            name: &str,
            depth_left: usize,
        ) -> Result<()> {
            if depth_left == 0 {
                return Err(NsepError::UnsafePath(format!(
                    "cleanup directory nesting depth exceeded at `{}`",
                    dir_path.display()
                )));
            }
            match statat(parent_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                        return Err(NsepError::UnsafePath(format!(
                            "refusing cleanup of symlink or non-directory `{}`",
                            dir_path.display()
                        )));
                    }
                }
                Err(rustix::io::Errno::NOENT) => return Ok(()),
                Err(e) => return Err(map_nofollow_err(&dir_path.display().to_string(), e)),
            }

            let dir_fd = File::from(
                openat(
                    parent_fd,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(|e| map_nofollow_err(&dir_path.display().to_string(), e))?,
            );

            for entry_res in fs::read_dir(dir_path)? {
                let entry = entry_res?;
                let child_name_os = entry.file_name();
                let child_path = dir_path.join(&child_name_os);
                let child_desc = child_path.display().to_string();
                let st = match statat(&dir_fd, &child_name_os, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => st,
                    Err(rustix::io::Errno::NOENT) => continue,
                    Err(e) => return Err(map_nofollow_err(&child_desc, e)),
                };
                match FileType::from_raw_mode(st.st_mode) {
                    FileType::RegularFile => {
                        unlinkat(&dir_fd, &child_name_os, AtFlags::empty())
                            .map_err(|e| map_nofollow_err(&child_desc, e))?;
                    }
                    FileType::Directory => {
                        let Some(child_str) = child_name_os.to_str() else {
                            return Err(NsepError::UnsafePath(format!(
                                "non-UTF-8 directory name inside cleanup tree `{child_desc}`"
                            )));
                        };
                        clean_subdir_unix(&dir_fd, &child_path, child_str, depth_left - 1)?;
                    }
                    _ => {
                        return Err(NsepError::UnsafePath(format!(
                            "refusing cleanup across symlink or special file `{child_desc}`"
                        )));
                    }
                }
            }

            unlinkat(parent_fd, name, AtFlags::REMOVEDIR)
                .map_err(|e| map_nofollow_err(&dir_path.display().to_string(), e))?;
            Ok(())
        }

        let parent_fd = open_dir_nofollow(parent_dir)?;
        clean_subdir_unix(&parent_fd, &target, entry_name, max_depth)?;
        fsync(&parent_fd).map_err(|e| NsepError::Io(e.into()))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        fn clean_subdir_nonunix(dir_path: &Path, depth_left: usize) -> Result<()> {
            if depth_left == 0 {
                return Err(NsepError::UnsafePath(format!(
                    "cleanup directory nesting depth exceeded at `{}`",
                    dir_path.display()
                )));
            }
            let meta = match fs::symlink_metadata(dir_path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(NsepError::Io(e)),
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing cleanup of symlink or non-directory `{}`",
                    dir_path.display()
                )));
            }
            for entry_res in fs::read_dir(dir_path)? {
                let entry = entry_res?;
                let child = entry.path();
                let child_meta = fs::symlink_metadata(&child)?;
                if child_meta.file_type().is_symlink() {
                    return Err(NsepError::UnsafePath(format!(
                        "refusing cleanup across symlink `{}`",
                        child.display()
                    )));
                } else if child_meta.is_file() {
                    fs::remove_file(&child)?;
                } else if child_meta.is_dir() {
                    clean_subdir_nonunix(&child, depth_left - 1)?;
                } else {
                    return Err(NsepError::UnsafePath(format!(
                        "refusing cleanup across non-regular object `{}`",
                        child.display()
                    )));
                }
            }
            fs::remove_dir(dir_path)?;
            Ok(())
        }

        ensure_dir_nofollow(parent_dir)?;
        if fs::symlink_metadata(&target).is_ok() {
            check_no_intermediate_user_symlinks(parent_dir)?;
            let _ = target_desc;
            clean_subdir_nonunix(&target, max_depth)?;
        }
        Ok(())
    }
}

pub(crate) fn ensure_dir_nofollow(parent: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let _ = open_dir_nofollow(parent)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        check_no_intermediate_user_symlinks(parent)?;
        let meta = fs::symlink_metadata(parent)
            .map_err(|e| map_io_path_err(&parent.display().to_string(), e))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(NsepError::UnsafePath(format!(
                "`{}` must be a regular directory (not a symlink)",
                parent.display()
            )));
        }
        Ok(())
    }
}

/// Opens an existing private key file without following symlinks, verifying on the open
/// descriptor that it is a regular file and (on Unix) has no group/other permission bits.
pub(crate) fn open_private_key_file_nofollow(path: &Path) -> Result<File> {
    let file = open_regular_file_path_nofollow(path)?;

    #[cfg(unix)]
    {
        let st = rustix::fs::fstat(&file).map_err(|e| NsepError::Io(e.into()))?;
        let perms = st.st_mode & 0o777;
        if (perms & 0o077) != 0 {
            return Err(NsepError::KeyError(format!(
                "refusing overly permissive private key file `{}` (mode {:03o}); restrict to owner-only with `chmod 600`",
                path.display(),
                perms
            )));
        }
    }
    Ok(file)
}

#[cfg(test)]
mod audit_007_tests {
    use super::*;
    use std::cell::Cell;

    fn write_deterministic_pattern(path: &Path, total_bytes: usize) -> Vec<u8> {
        let mut f = fs::File::create(path).expect("create test file");
        let mut out_prefix = Vec::with_capacity(total_bytes.min(4096));
        let mut chunk = [0u8; 4096];
        let mut remaining = total_bytes;
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        while remaining > 0 {
            let take = remaining.min(chunk.len());
            for byte in &mut chunk[..take] {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (seed >> 24) as u8;
            }
            f.write_all(&chunk[..take]).expect("write test chunk");
            if out_prefix.is_empty() {
                out_prefix.extend_from_slice(&chunk[..take]);
            }
            remaining -= take;
        }
        f.sync_all().expect("sync test file");
        out_prefix
    }

    #[test]
    fn bounded_reader_stops_at_take_limit_when_len_hint_lies_or_stream_grows() {
        // Infinite reader paired with tiny claimed initial_len_hint must fail fast at limit + 1.
        let err = read_bounded_from_reader(
            std::io::repeat(b'x'),
            "infinite-lying.json",
            1024,
            Some(16),
            BoundedReadKind::TrustStore,
        )
        .expect_err("infinite reader must stop at take(max + 1)");
        assert!(matches!(err, NsepError::TrustViolation(_)), "got: {err}");
        assert!(err.to_string().contains("exceeds maximum allowed size"));

        // Reader without length hint delivering exact boundary succeeds.
        let exact = vec![b'y'; 1024];
        let read_exact = read_bounded_from_reader(
            &exact[..],
            "exact.json",
            1024,
            None,
            BoundedReadKind::TrustStore,
        )
        .expect("exact limit must succeed");
        assert_eq!(read_exact.len(), 1024);

        // Reader without length hint delivering limit + 1 fails cleanly.
        let plus_one = vec![b'z'; 1025];
        let err_plus_one = read_bounded_from_reader(
            &plus_one[..],
            "plus-one.json",
            1024,
            None,
            BoundedReadKind::TrustStore,
        )
        .expect_err("limit + 1 must fail");
        assert!(
            matches!(err_plus_one, NsepError::TrustViolation(_)),
            "got: {err_plus_one}"
        );
    }

    #[test]
    fn stream_package_payload_verifies_existing_blob_and_rejects_corrupt_blob() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("model.bin");
        let sha_dir = tmp.path().join("sha256");
        fs::create_dir_all(&sha_dir).expect("create sha dir");
        write_deterministic_pattern(&src, 200 * 1024 + 77);

        let limits = ResourceLimits::default();
        let (len1, digest1, stats1) =
            stream_package_payload_nofollow(&src, &sha_dir, "model.bin", &limits, 0, None)
                .expect("initial stream package");
        assert_eq!(len1, 200 * 1024 + 77);
        assert!(stats1.chunks_read >= 3);
        assert!(stats1.max_chunk_bytes <= STREAM_CHUNK_SIZE_BYTES);

        // Valid existing blob is verified and reused cleanly.
        let (len2, digest2, _) =
            stream_package_payload_nofollow(&src, &sha_dir, "model.bin", &limits, 0, None)
                .expect("verified reuse succeeds");
        assert_eq!(len2, len1);
        assert_eq!(digest2, digest1);

        // Corrupt the stored content-addressed blob at offset 500; re-packaging must fail cleanly
        // without overwriting the corrupted blob.
        let blob_path = sha_dir.join(&digest1);
        let mut blob_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&blob_path)
            .expect("open blob for corruption test");
        let mut byte = [0u8; 1];
        blob_file.seek(SeekFrom::Start(500)).expect("seek blob");
        blob_file.read_exact(&mut byte).expect("read original byte");
        let corrupted = byte[0] ^ 0xFF;
        blob_file
            .seek(SeekFrom::Start(500))
            .expect("seek blob write");
        blob_file
            .write_all(&[corrupted])
            .expect("write corrupt byte");
        blob_file.sync_all().expect("sync corrupt blob");
        drop(blob_file);

        let err = stream_package_payload_nofollow(&src, &sha_dir, "model.bin", &limits, 0, None)
            .expect_err("corrupt existing blob must fail closed");
        assert!(matches!(err, NsepError::IntegrityFailure(_)), "got: {err}");

        let mut verify_corrupt = File::open(&blob_path).expect("reopen blob");
        verify_corrupt
            .seek(SeekFrom::Start(500))
            .expect("seek verify corrupt");
        let mut after_byte = [0u8; 1];
        verify_corrupt
            .read_exact(&mut after_byte)
            .expect("read byte after failure");
        assert_eq!(
            after_byte[0], corrupted,
            "corrupt blob must not have been silently overwritten"
        );
    }

    #[test]
    fn stream_package_payload_rejects_mid_stream_growth_and_truncation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let limits = ResourceLimits::default();

        // Case 1: Source grows after chunk 1.
        let src_grow = tmp.path().join("grow.bin");
        let sha_dir_grow = tmp.path().join("sha-grow");
        fs::create_dir_all(&sha_dir_grow).expect("create sha grow");
        write_deterministic_pattern(&src_grow, 256 * 1024);
        let grew = Cell::new(false);
        let hook_grow = |chunk_idx: u64| {
            if chunk_idx == 1 && !grew.get() {
                grew.set(true);
                let mut f = fs::OpenOptions::new()
                    .append(true)
                    .open(&src_grow)
                    .expect("open for append");
                f.write_all(&[0xAA; 512]).expect("append bytes");
                f.sync_all().expect("sync append");
            }
        };
        let err_grow = stream_package_payload_nofollow(
            &src_grow,
            &sha_dir_grow,
            "grow.bin",
            &limits,
            0,
            Some(&hook_grow),
        )
        .expect_err("growing source during streaming must fail");
        assert!(
            matches!(err_grow, NsepError::IntegrityFailure(_)),
            "got: {err_grow}"
        );
        // No leaked .pkg-tmp files remain in destination directory.
        assert_eq!(fs::read_dir(&sha_dir_grow).unwrap().count(), 0);

        // Case 2: Source is truncated after chunk 1.
        let src_trunc = tmp.path().join("trunc.bin");
        let sha_dir_trunc = tmp.path().join("sha-trunc");
        fs::create_dir_all(&sha_dir_trunc).expect("create sha trunc");
        write_deterministic_pattern(&src_trunc, 256 * 1024);
        let truncated = Cell::new(false);
        let hook_trunc = |chunk_idx: u64| {
            if chunk_idx == 1 && !truncated.get() {
                truncated.set(true);
                let f = fs::OpenOptions::new()
                    .write(true)
                    .open(&src_trunc)
                    .expect("open for truncate");
                f.set_len(1024).expect("truncate source");
                f.sync_all().expect("sync truncate");
            }
        };
        let err_trunc = stream_package_payload_nofollow(
            &src_trunc,
            &sha_dir_trunc,
            "trunc.bin",
            &limits,
            0,
            Some(&hook_trunc),
        )
        .expect_err("truncated source during streaming must fail");
        assert!(
            matches!(err_trunc, NsepError::IntegrityFailure(_)),
            "got: {err_trunc}"
        );
        assert_eq!(fs::read_dir(&sha_dir_trunc).unwrap().count(), 0);
    }
}
