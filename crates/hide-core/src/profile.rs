//! Profiles group entries under env var names for a project, e.g. `hideos-dev`
//! → `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`. [`Vault::resolve_env`] turns a
//! profile and/or explicit entry references into the variables to inject.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    entry::Entry,
    error::{Error, Result},
    secret::SecretString,
    vault::Vault,
};

pub const MAX_PROFILE_NAME_LEN: usize = 64;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub vars: Vec<ProfileVar>,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    /// Bumped on every change, like [`Entry::rev`].
    #[serde(default)]
    pub rev: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileVar {
    pub env_var: String,
    pub entry: Uuid,
    /// Which of the entry's custom fields to inject; `None` is its main secret.
    #[serde(default)]
    pub field: Option<String>,
}

impl Profile {
    pub fn new(name: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            description: String::new(),
            vars: Vec::new(),
            created: now,
            updated: now,
            rev: 0,
        }
    }

    /// Adds or re-points `env_var`. `field` names a custom field of the entry,
    /// or `None` for its main secret.
    pub fn set_var(&mut self, env_var: impl Into<String>, entry: Uuid, field: Option<String>) {
        let env_var = env_var.into();
        match self.vars.iter_mut().find(|v| v.env_var == env_var) {
            Some(existing) => {
                existing.entry = entry;
                existing.field = field;
            }
            None => self.vars.push(ProfileVar {
                env_var,
                entry,
                field,
            }),
        }
    }

    pub fn remove_var(&mut self, env_var: &str) -> bool {
        let before = self.vars.len();
        self.vars.retain(|v| v.env_var != env_var);
        self.vars.len() != before
    }
}

/// Letters, digits, `.`, `_` and `-`, so names work unquoted on the command line.
pub fn is_valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_PROFILE_NAME_LEN
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// `[A-Za-z_][A-Za-z0-9_]*`, the portable env var name shape.
pub fn is_valid_env_var(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 128
}

/// What to inject: a profile and/or explicit entries. Explicit entries win
/// over profile variables with the same name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSpec {
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub vars: Vec<VarRef>,
}

impl EnvSpec {
    pub fn is_empty(&self) -> bool {
        self.profile.is_none() && self.vars.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarRef {
    /// Defaults to the entry's own env var name.
    #[serde(default)]
    pub env_var: Option<String>,
    /// Entry title, matched case-insensitively.
    pub entry: String,
}

impl VarRef {
    /// Parses `NAME=Entry title` or just `Entry title`.
    pub fn parse(s: &str) -> Self {
        match s.split_once('=') {
            Some((name, entry)) if is_valid_env_var(name.trim()) => Self {
                env_var: Some(name.trim().to_owned()),
                entry: entry.trim().to_owned(),
            },
            _ => Self {
                env_var: None,
                entry: s.trim().to_owned(),
            },
        }
    }
}

/// A custom field's value, or the entry's main secret when `field` is `None`.
fn value_of(entry: &Entry, field: Option<&str>) -> Option<SecretString> {
    match field {
        None => Some(entry.primary_secret().clone()),
        Some(name) => entry.custom(name).map(|f| f.value.clone()),
    }
}

#[derive(Debug)]
pub struct ResolvedVar {
    pub env_var: String,
    pub entry_id: Uuid,
    pub entry_title: String,
    pub value: SecretString,
}

impl Vault {
    pub fn profiles(&self) -> &[Profile] {
        &self.data.profiles
    }

    pub fn profile(&self, id: Uuid) -> Option<&Profile> {
        self.data.profiles.iter().find(|p| p.id == id)
    }

    pub fn find_profile(&self, name: &str) -> Option<&Profile> {
        let name = name.trim();
        self.data
            .profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn add_profile(&mut self, mut profile: Profile) -> Result<Uuid> {
        self.validate_profile(&profile)?;
        self.revive_profile(&mut profile);
        let id = profile.id;
        self.data.profiles.push(profile);
        self.dirty = true;
        Ok(id)
    }

    /// Edits a profile; the edit is rejected (and undone) if the result is invalid.
    pub fn update_profile(&mut self, id: Uuid, edit: impl FnOnce(&mut Profile)) -> Result<()> {
        let mut updated = self
            .profile(id)
            .cloned()
            .ok_or_else(|| Error::Profile(format!("no profile with id {id}")))?;
        edit(&mut updated);
        updated.id = id;
        updated.updated = Utc::now();
        updated.rev = updated.rev.saturating_add(1);
        self.validate_profile(&updated)?;
        let slot = self
            .data
            .profiles
            .iter_mut()
            .find(|p| p.id == id)
            .expect("checked above");
        *slot = updated;
        self.dirty = true;
        Ok(())
    }

    pub fn remove_profile(&mut self, id: Uuid) -> Result<Profile> {
        let index = self
            .data
            .profiles
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| Error::Profile(format!("no profile with id {id}")))?;
        self.dirty = true;
        let profile = self.data.profiles.remove(index);
        self.record_deleted_profile(&profile);
        Ok(profile)
    }

    fn validate_profile(&self, profile: &Profile) -> Result<()> {
        if !is_valid_profile_name(&profile.name) {
            return Err(Error::Profile(format!(
                "profile names use letters, digits, '.', '_' and '-' (got {:?})",
                profile.name
            )));
        }
        if self
            .find_profile(&profile.name)
            .is_some_and(|other| other.id != profile.id)
        {
            return Err(Error::Profile(format!(
                "a profile named {:?} already exists",
                profile.name
            )));
        }
        for (i, var) in profile.vars.iter().enumerate() {
            if !is_valid_env_var(&var.env_var) {
                return Err(Error::Profile(format!(
                    "{:?} isn't a valid variable name",
                    var.env_var
                )));
            }
            if profile.vars[..i].iter().any(|v| v.env_var == var.env_var) {
                return Err(Error::Profile(format!("{} is set twice", var.env_var)));
            }
            if self.get(var.entry).is_none() {
                return Err(Error::EntryNotFound(var.entry));
            }
        }
        Ok(())
    }

    /// Resolves `spec` into variables. Reports every problem at once rather
    /// than stopping at the first, so the user can fix them in one go.
    pub fn resolve_env(&self, spec: &EnvSpec) -> Result<Vec<ResolvedVar>> {
        let mut problems = Vec::new();
        let mut out: Vec<ResolvedVar> = Vec::new();
        let mut put = |var: ResolvedVar| match out.iter_mut().find(|v| v.env_var == var.env_var) {
            Some(existing) => *existing = var,
            None => out.push(var),
        };

        if let Some(name) = &spec.profile {
            match self.find_profile(name) {
                None => problems.push(format!("no profile named {name:?}")),
                Some(profile) => {
                    for var in &profile.vars {
                        let Some(e) = self.get(var.entry) else {
                            problems.push(format!(
                                "{} in profile {:?} points to a deleted entry",
                                var.env_var, profile.name
                            ));
                            continue;
                        };
                        match value_of(e, var.field.as_deref()) {
                            Some(value) => put(ResolvedVar {
                                env_var: var.env_var.clone(),
                                entry_id: e.id,
                                entry_title: e.title.clone(),
                                value,
                            }),
                            None => problems.push(format!(
                                "{} in profile {:?} wants the {:?} field of {:?}, which it no longer has",
                                var.env_var,
                                profile.name,
                                var.field.as_deref().unwrap_or_default(),
                                e.title
                            )),
                        }
                    }
                }
            }
        }

        for r in &spec.vars {
            let Some(e) = self.find_by_title(&r.entry) else {
                problems.push(format!("no entry titled {:?}", r.entry));
                continue;
            };
            let name = r.env_var.clone().or_else(|| e.env_var().map(str::to_owned));
            match name {
                None => problems.push(format!(
                    "{:?} has no env var name; use NAME={}",
                    e.title, e.title
                )),
                Some(n) if !is_valid_env_var(&n) => {
                    problems.push(format!("{n:?} isn't a valid variable name"));
                }
                Some(n) => put(ResolvedVar {
                    env_var: n,
                    entry_id: e.id,
                    entry_title: e.title.clone(),
                    value: e.primary_secret().clone(),
                }),
            }
        }

        if problems.is_empty() {
            Ok(out)
        } else {
            Err(Error::Env(problems))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(is_valid_profile_name("hideos-dev.v2_x"));
        assert!(!is_valid_profile_name("has space"));
        assert!(!is_valid_profile_name(""));
        assert!(is_valid_env_var("ANTHROPIC_API_KEY"));
        assert!(is_valid_env_var("_x1"));
        assert!(!is_valid_env_var("1X"));
        assert!(!is_valid_env_var("A-B"));
        assert!(!is_valid_env_var(""));
    }

    #[test]
    fn var_ref_parse() {
        assert_eq!(
            VarRef::parse("GH=GitHub PAT"),
            VarRef {
                env_var: Some("GH".into()),
                entry: "GitHub PAT".into()
            }
        );
        // Not a valid name before '=', so the whole thing is a title.
        assert_eq!(VarRef::parse("a b=c").env_var, None);
        assert_eq!(VarRef::parse(" Claude ").entry, "Claude");
    }
}
