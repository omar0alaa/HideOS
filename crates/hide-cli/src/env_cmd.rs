//! `hide run`, `hide env` and `hide project`.

use std::{
    env, fs,
    io::{self, IsTerminal},
    process::Command as Process,
};

use anyhow::{Context as _, Result, anyhow, bail};
use hide_agent::{Context, EnvSource, Request, Response};
use hide_core::{
    EnvSpec, PROJECT_FILE_NAME, Project, ProjectFile, VarRef, Vault, profile::is_valid_env_var,
    profile::is_valid_profile_name,
};
use zeroize::Zeroizing;

use crate::{
    Ctx, agent,
    cli::{EnvArgs, EnvFormat, ProjectCommand},
    input::confirm,
};

type Vars = Vec<(String, Zeroizing<String>)>;

enum Source {
    Spec(EnvSpec),
    Project(Project),
}

/// Explicit --profile/--with win; otherwise the nearest .hideos file.
fn source(args: &EnvArgs) -> Result<Source> {
    if args.profile.is_some() || !args.with.is_empty() {
        return Ok(Source::Spec(EnvSpec {
            profile: args.profile.clone(),
            vars: args.with.iter().map(|w| VarRef::parse(w)).collect(),
        }));
    }
    if args.no_project {
        bail!("nothing to inject; pass --profile or --with");
    }
    let project = match &args.project {
        Some(path) => Project::load(path)?,
        None => Project::find(&env::current_dir()?)?.ok_or_else(|| {
            anyhow!(
                "nothing to inject: pass --profile or --with, or add a {PROJECT_FILE_NAME} file \
                 (`hide project init`)"
            )
        })?,
    };
    if project.file.spec().is_empty() {
        bail!(
            "{} doesn't name a profile or any variables",
            project.path.display()
        );
    }
    Ok(Source::Project(project))
}

fn fetch(ctx: &Ctx, source: &Source, command: &str) -> Result<Vars> {
    let request = Request::Env {
        source: match source {
            Source::Spec(spec) => EnvSource::Spec(spec.clone()),
            Source::Project(p) => EnvSource::Project {
                path: p.path.display().to_string(),
            },
        },
        context: Context {
            cwd: env::current_dir().ok().map(|d| d.display().to_string()),
            command: Some(command.to_owned()),
        },
    };
    if let Some(response) = agent::ask(ctx, request)? {
        return match response {
            Response::Env { vars } => Ok(vars
                .into_iter()
                .map(|v| (v.name, Zeroizing::new(v.value.expose().to_owned())))
                .collect()),
            other => bail!("unexpected reply from HideOS: {other:?}"),
        };
    }

    let mut vault = ctx.unlock()?;
    let spec = match source {
        Source::Spec(spec) => spec.clone(),
        Source::Project(project) => {
            ensure_trusted(&mut vault, project)?;
            project.file.spec()
        }
    };
    let resolved = vault.resolve_env(&spec)?;
    for var in &resolved {
        vault.mark_used(var.entry_id)?;
    }
    if let Err(e) = vault.save() {
        eprintln!("warning: couldn't record last use: {e}");
    }
    Ok(resolved
        .into_iter()
        .map(|r| (r.env_var, Zeroizing::new(r.value.expose().to_owned())))
        .collect())
}

/// A `.hideos` from a cloned repo could ask for anything, so the first use of
/// each version of the file needs a yes.
fn ensure_trusted(vault: &mut Vault, project: &Project) -> Result<()> {
    if vault.is_trusted(project) {
        return Ok(());
    }
    eprintln!("{} asks for:", project.path.display());
    describe(&project.file);
    if !io::stdin().is_terminal() {
        bail!("this .hideos file isn't trusted yet; run `hide project trust` first");
    }
    if !confirm("Trust this file and continue?")? {
        bail!("not trusted; nothing was injected");
    }
    vault.trust_project(project);
    vault.save()?;
    Ok(())
}

fn describe(file: &ProjectFile) {
    if let Some(profile) = &file.profile {
        eprintln!("  everything in profile {profile:?}");
    }
    for (name, entry) in &file.env {
        eprintln!("  {name} ← {entry:?}");
    }
}

pub fn run(ctx: &Ctx, args: &EnvArgs, command: &[String]) -> Result<()> {
    let source = source(args)?;
    let program = which::which(&command[0])
        .with_context(|| format!("couldn't find {:?} on PATH", command[0]))?;
    let vars = fetch(ctx, &source, &command.join(" "))?;
    if vars.is_empty() {
        bail!("that resolves to no variables");
    }
    eprintln!(
        "hide: injecting {}",
        vars.iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );

    // Ctrl+C reaches the child too; we stay alive to pass on its exit code.
    let _ = ctrlc::set_handler(|| {});
    let status = Process::new(&program)
        .args(&command[1..])
        .envs(vars.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .status()
        .with_context(|| format!("couldn't start {}", program.display()))?;
    drop(vars);
    std::process::exit(status.code().unwrap_or(1));
}

pub fn print_env(ctx: &Ctx, args: &EnvArgs, format: EnvFormat) -> Result<()> {
    let source = source(args)?;
    let vars = fetch(ctx, &source, "hide env")?;
    if vars.is_empty() {
        bail!("that resolves to no variables");
    }
    eprintln!("warning: these are secrets in plaintext; don't commit or share this output.");
    match format {
        EnvFormat::Dotenv => {
            for (name, value) in &vars {
                let escaped = value
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
                    .replace('\r', "\\r");
                println!("{name}=\"{}\"", Zeroizing::new(escaped).as_str());
            }
        }
        EnvFormat::Powershell => {
            for (name, value) in &vars {
                println!(
                    "$env:{name} = '{}'",
                    Zeroizing::new(value.replace('\'', "''")).as_str()
                );
            }
        }
        EnvFormat::Json => {
            let map: serde_json::Map<String, serde_json::Value> = vars
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::String(v.to_string())))
                .collect();
            let json = Zeroizing::new(serde_json::to_string_pretty(&map)?);
            println!("{}", json.as_str());
        }
    }
    Ok(())
}

pub fn project(ctx: &Ctx, cmd: ProjectCommand) -> Result<()> {
    match cmd {
        ProjectCommand::Init {
            profile,
            with,
            force,
        } => {
            let path = env::current_dir()?.join(PROJECT_FILE_NAME);
            if path.exists() && !force {
                bail!(
                    "{} already exists (use --force to replace it)",
                    path.display()
                );
            }
            if let Some(p) = &profile
                && !is_valid_profile_name(p)
            {
                bail!("{p:?} isn't a valid profile name");
            }
            let mut file = ProjectFile {
                profile,
                ..Default::default()
            };
            for w in &with {
                match VarRef::parse(w) {
                    VarRef {
                        env_var: Some(name),
                        entry,
                    } if is_valid_env_var(&name) && !entry.is_empty() => {
                        file.env.insert(name, entry);
                    }
                    _ => bail!("--with needs NAME=Entry title here (got {w:?})"),
                }
            }
            if file.spec().is_empty() {
                bail!("give --profile and/or --with NAME=Entry");
            }
            let text = format!(
                "# HideOS project file: names the secrets this project needs, never their values.\n\
                 # Run `hide run -- <command>` in this folder to inject them.\n\n{}",
                file.to_toml()
            );
            fs::write(&path, text)?;
            eprintln!("Created {}.", path.display());
            eprintln!("Run `hide project trust` once so `hide run` can use it without asking.");
        }
        ProjectCommand::Show => {
            let cwd = env::current_dir()?;
            match Project::find(&cwd)? {
                None => println!(
                    "No {PROJECT_FILE_NAME} file in {} or its parents.",
                    cwd.display()
                ),
                Some(project) => {
                    println!("{}\n", project.path.display());
                    print!("{}", fs::read_to_string(&project.path)?);
                }
            }
        }
        ProjectCommand::Trust { path } => {
            let project = find_or_load(path.as_deref())?;
            let mut vault = ctx.unlock()?;
            eprintln!("{} asks for:", project.path.display());
            describe(&project.file);
            vault.trust_project(&project);
            vault.save()?;
            eprintln!("Trusted. `hide run` will use it without asking until the file changes.");
        }
        ProjectCommand::Untrust { path } => {
            let project = find_or_load(path.as_deref())?;
            let mut vault = ctx.unlock()?;
            if !vault.untrust_project(&project.path.to_string_lossy()) {
                bail!("{} wasn't trusted", project.path.display());
            }
            vault.save()?;
            eprintln!("No longer trusted: {}", project.path.display());
        }
    }
    Ok(())
}

fn find_or_load(path: Option<&std::path::Path>) -> Result<Project> {
    match path {
        Some(p) => Ok(Project::load(p)?),
        None => Project::find(&env::current_dir()?)?
            .ok_or_else(|| anyhow!("no {PROJECT_FILE_NAME} file here or in any parent folder")),
    }
}
