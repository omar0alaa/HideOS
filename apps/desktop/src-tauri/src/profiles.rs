//! Profiles and trusted `.hideos` files.

use chrono::{DateTime, Utc};
use hide_core::{Profile, ProfileVar, Uuid};
use serde::{Deserialize, Serialize};
use tauri::State;

use crate::{
    AppState,
    dto::{CmdResult, CommandError},
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDto {
    id: Uuid,
    name: String,
    description: String,
    vars: Vec<ProfileVarDto>,
    updated: DateTime<Utc>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileVarDto {
    env_var: String,
    entry_id: Uuid,
    /// `None` for the entry's main secret, else the custom field's name.
    field: Option<String>,
    /// `None` if the entry was deleted.
    entry_title: Option<String>,
    entry_kind: Option<&'static str>,
    /// The entry no longer has the field this variable names.
    missing_field: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileInput {
    id: Option<Uuid>,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    vars: Vec<ProfileVarInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileVarInput {
    env_var: String,
    entry_id: Uuid,
    #[serde(default)]
    field: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedProjectDto {
    path: String,
    trusted_at: DateTime<Utc>,
}

#[tauri::command]
pub fn list_profiles(state: State<'_, AppState>) -> CmdResult<Vec<ProfileDto>> {
    state.with_vault(|v| {
        let mut out: Vec<ProfileDto> = v
            .profiles()
            .iter()
            .map(|p| ProfileDto {
                id: p.id,
                name: p.name.clone(),
                description: p.description.clone(),
                updated: p.updated,
                vars: p
                    .vars
                    .iter()
                    .map(|var| {
                        let entry = v.get(var.entry);
                        ProfileVarDto {
                            env_var: var.env_var.clone(),
                            entry_id: var.entry,
                            field: var.field.clone(),
                            entry_title: entry.map(|e| e.title.clone()),
                            entry_kind: entry.map(|e| e.kind.type_name()),
                            missing_field: match (entry, &var.field) {
                                (Some(e), Some(name)) => e.custom(name).is_none(),
                                _ => false,
                            },
                        }
                    })
                    .collect(),
            })
            .collect();
        out.sort_by_key(|p| p.name.to_lowercase());
        Ok(out)
    })
}

#[tauri::command]
pub fn save_profile(state: State<'_, AppState>, input: ProfileInput) -> CmdResult<Uuid> {
    let name = input.name.trim().to_owned();
    let description = input.description.trim().to_owned();
    let vars: Vec<ProfileVar> = input
        .vars
        .into_iter()
        .map(|v| ProfileVar {
            env_var: v.env_var.trim().to_owned(),
            entry: v.entry_id,
            field: v
                .field
                .map(|f| f.trim().to_owned())
                .filter(|f| !f.is_empty()),
        })
        .collect();
    state.mutate(|v| match input.id {
        None => {
            let mut profile = Profile::new(name);
            profile.description = description;
            profile.vars = vars;
            Ok(v.add_profile(profile)?)
        }
        Some(id) => {
            v.update_profile(id, |p| {
                p.name = name;
                p.description = description;
                p.vars = vars;
            })?;
            Ok(id)
        }
    })
}

#[tauri::command]
pub fn delete_profile(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.mutate(|v| v.remove_profile(id).map(drop).map_err(CommandError::from))
}

#[tauri::command]
pub fn list_trusted_projects(state: State<'_, AppState>) -> CmdResult<Vec<TrustedProjectDto>> {
    state.with_vault(|v| {
        Ok(v.trusted_projects()
            .iter()
            .map(|t| TrustedProjectDto {
                path: t.path.clone(),
                trusted_at: t.trusted_at,
            })
            .collect())
    })
}

#[tauri::command]
pub fn untrust_project(state: State<'_, AppState>, path: String) -> CmdResult<()> {
    state.mutate(|v| {
        v.untrust_project(&path);
        Ok(())
    })
}
