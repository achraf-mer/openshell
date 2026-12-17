// SPDX-License-Identifier: Apache-2.0

//! Atomically publish managed provider files on the guest's read-only bind mount.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use crate::provider_files::{ProviderFiles, validate_path};

const PROVIDER_GENERATIONS_DIR: &str = ".generations";
const PROVIDER_PUBLISHED_LINK: &str = "providers";
const PROVIDER_STAGING_LINK: &str = ".providers.next";

/// Manages generation-switched publication of managed provider config files
/// inside a dedicated read-only `tmpfs` mounted at `/run/openshell`.
pub struct ProviderFilesStage {
    base_dir: PathBuf,
    next_generation: Mutex<u64>,
}

/// A fully staged provider-file generation ready for atomic publication.
///
/// Dropping without calling [`Self::commit`] removes the staged generation
/// directory and temporary symlink without modifying the published set.
pub struct StagedProviderGeneration<'a> {
    base_dir: &'a Path,
    gen_dir: PathBuf,
    next_link: PathBuf,
    file_count: usize,
    guard: MutexGuard<'a, u64>,
    committed: bool,
}

impl ProviderFilesStage {
    /// Initialize `base_dir` with an empty generation (`g0`) and publish
    /// `providers -> .generations/g0`.
    pub fn initialize(base_dir: PathBuf) -> io::Result<Self> {
        let stage = Self {
            base_dir,
            next_generation: Mutex::new(0),
        };
        stage.stage(&HashMap::new())?.commit()?;
        Ok(stage)
    }

    /// Validate and stage a complete provider-file generation under
    /// `.generations/g<N>` plus a temporary symlink `.providers.next`.
    pub fn stage(
        &self,
        files: &HashMap<String, String>,
    ) -> io::Result<StagedProviderGeneration<'_>> {
        ProviderFiles::validate(files)?;
        let guard = self
            .next_generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_id = *guard;
        let gen_name = format!("g{gen_id}");
        let generations_root = self.base_dir.join(PROVIDER_GENERATIONS_DIR);
        let gen_dir = generations_root.join(&gen_name);
        let next_link = self.base_dir.join(PROVIDER_STAGING_LINK);

        fs::create_dir_all(&generations_root)?;
        fs::set_permissions(&generations_root, fs::Permissions::from_mode(0o755))?;
        let _ = fs::remove_dir_all(&gen_dir);
        let _ = fs::remove_file(&next_link);
        fs::create_dir(&gen_dir)?;
        // From here on, Drop rolls back every failed write or publication.
        let staged = StagedProviderGeneration {
            base_dir: &self.base_dir,
            gen_dir,
            next_link,
            file_count: files.len(),
            guard,
            committed: false,
        };
        fs::set_permissions(&staged.gen_dir, fs::Permissions::from_mode(0o755))?;
        let mut entries: Vec<_> = files.iter().collect();
        entries.sort_unstable_by_key(|(path, _)| *path);
        for (guest_path, content) in entries {
            let (provider, name) = validate_path(guest_path)?;
            let dir = staged.gen_dir.join(provider);
            fs::create_dir_all(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
            let mut file = File::create(dir.join(name))?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            file.set_permissions(fs::Permissions::from_mode(0o444))?;
        }
        symlink(
            Path::new(PROVIDER_GENERATIONS_DIR).join(gen_name),
            &staged.next_link,
        )?;
        Ok(staged)
    }
}

impl StagedProviderGeneration<'_> {
    /// Atomically switch `providers` to the staged generation and prune older
    /// generation directories.
    pub fn commit(mut self) -> io::Result<usize> {
        let published = self.base_dir.join(PROVIDER_PUBLISHED_LINK);
        fs::rename(&self.next_link, &published)?;
        *self.guard = self.guard.saturating_add(1);
        self.committed = true;

        let generations_root = self.base_dir.join(PROVIDER_GENERATIONS_DIR);
        if let Ok(entries) = fs::read_dir(&generations_root) {
            for entry in entries.flatten() {
                if entry.path() != self.gen_dir {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        Ok(self.file_count)
    }
}

impl Drop for StagedProviderGeneration<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.next_link);
            let _ = fs::remove_dir_all(&self.gen_dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpublished_generations_are_discarded_and_empty_snapshots_clear_files() {
        let root = tempfile::tempdir().unwrap();
        let stage = ProviderFilesStage::initialize(root.path().to_path_buf()).unwrap();
        let file = root
            .path()
            .join(PROVIDER_PUBLISHED_LINK)
            .join("acme/config");
        let files = HashMap::from([(
            "/run/openshell/providers/acme/config".into(),
            "initial".into(),
        )]);
        assert_eq!(stage.stage(&files).unwrap().commit().unwrap(), 1);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o444
        );

        let empty = HashMap::new();
        drop(stage.stage(&empty).unwrap());
        assert_eq!(fs::read_to_string(&file).unwrap(), "initial");
        assert!(!root.path().join(PROVIDER_STAGING_LINK).is_symlink());
        let generations = root.path().join(PROVIDER_GENERATIONS_DIR);
        assert_eq!(fs::read_dir(&generations).unwrap().count(), 1);

        assert_eq!(stage.stage(&empty).unwrap().commit().unwrap(), 0);
        assert!(!file.exists());
        assert_eq!(fs::read_dir(generations).unwrap().count(), 1);
    }
}
