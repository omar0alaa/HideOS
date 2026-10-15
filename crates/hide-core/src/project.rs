//! `.hideos` project files name the secrets a project needs, never the
//! secrets themselves, so they're safe to commit:
//!
//! ```toml
//! profile = "hideos-dev"
//!
//! [env]
//! ANTHROPIC_API_KEY = "Claude"   # env var = entry title
//! ```
//!
//! A cloned repo could ship a `.hideos` asking for unrelated secrets, so the
//! CLI only uses a project file without asking once it's trusted. Trust is
//! pinned to the file's SHA-256, so any edit asks again.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    error::{Error, Result},
    profile::{EnvSpec, VarRef},
    vault::Vault,
};

pub const PROJECT_FILE_NAME: &str = ".hideos";
const MAX_PROJECT_FILE_LEN: u64 = 64 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl ProjectFile {
    pub fn parse(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| Error::Project(format!("invalid .hideos file: {e}")))
    }

    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("ProjectFile always serializes")
    }

    pub fn spec(&self) -> EnvSpec {
        EnvSpec {
            profile: self.profile.clone(),
            vars: self
                .env
                .iter()
                .map(|(name, entry)| VarRef {
                    env_var: Some(name.clone()),
                    entry: entry.clone(),
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Project {
    /// Canonical path of the `.hideos` file.
    pub path: PathBuf,
    /// Hex SHA-256 of the file contents.
    pub hash: String,
    pub file: ProjectFile,
}

impl Project {
    pub fn load(path: &Path) -> Result<Self> {
        let path = dunce::canonicalize(path)?;
        if fs::metadata(&path)?.len() > MAX_PROJECT_FILE_LEN {
            return Err(Error::Project(format!(
                "{} is larger than 64 KiB",
                path.display()
            )));
        }
        let bytes = fs::read(&path)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::Project(format!("{} isn't UTF-8 text", path.display())))?;
        Ok(Self {
            file: ProjectFile::parse(text)?,
            hash: sha256_hex(&bytes),
            path,
        })
    }

    /// Looks for `.hideos` in `start` and each parent directory.
    pub fn find(start: &Path) -> Result<Option<Self>> {
        let start = dunce::canonicalize(start)?;
        for dir in start.ancestors() {
            let candidate = dir.join(PROJECT_FILE_NAME);
            if candidate.is_file() {
                return Self::load(&candidate).map(Some);
            }
        }
        Ok(None)
    }

    pub fn dir(&self) -> &Path {
        self.path.parent().unwrap_or(&self.path)
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedProject {
    pub path: String,
    pub hash: String,
    pub trusted_at: DateTime<Utc>,
}

fn same_path(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

impl Vault {
    pub fn trusted_projects(&self) -> &[TrustedProject] {
        &self.data.trusted_projects
    }

    /// True only if this exact file content was trusted at this path.
    pub fn is_trusted(&self, project: &Project) -> bool {
        let path = project.path.to_string_lossy();
        self.data
            .trusted_projects
            .iter()
            .any(|t| same_path(&t.path, &path) && t.hash == project.hash)
    }

    pub fn trust_project(&mut self, project: &Project) {
        let path = project.path.to_string_lossy().into_owned();
        self.data
            .trusted_projects
            .retain(|t| !same_path(&t.path, &path));
        self.data.trusted_projects.push(TrustedProject {
            path,
            hash: project.hash.clone(),
            trusted_at: Utc::now(),
        });
        self.dirty = true;
    }

    pub fn untrust_project(&mut self, path: &str) -> bool {
        let before = self.data.trusted_projects.len();
        self.data
            .trusted_projects
            .retain(|t| !same_path(&t.path, path));
        let removed = self.data.trusted_projects.len() != before;
        self.dirty |= removed;
        removed
    }
}
