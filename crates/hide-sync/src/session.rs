//! The parts of a sync both sides run the same way.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, TimeDelta, Utc};
use hide_core::{
    Entry, EntryKind, MergeOptions, MergeReport, Profile, Replica, TotpConfig, Uuid,
    attachment::{MAX_ATTACHMENT_DATA_LEN, MAX_ATTACHMENTS_PER_ENTRY},
    merge::{self, MergeError, TOMBSTONE_TTL, record_hash},
    profile::{is_valid_env_var, is_valid_profile_name},
};
use serde::Serialize;

use crate::{
    SyncError,
    protocol::{Manifest, Records, Summary, hex},
};

/// More records than any real vault has; anything above is refused.
const MAX_RECORDS: usize = 200_000;
/// The longest text (a title, a note, a secret) accepted in a received record.
const MAX_TEXT: usize = 1024 * 1024;
/// The most items in one list of a record: tags, URLs, scopes, history,
/// profile variables.
const MAX_LIST: usize = 1_000;
/// All the text in a received replica together, attachments included: a
/// vault's 25 MiB of attachments take about 33 MiB in base64.
const MAX_TOTAL_TEXT: usize = 64 * 1024 * 1024;
/// How far past the PC's clock a deletion may be dated. Pruning goes by that
/// clock, so a deletion dated years ahead would never be pruned.
const MAX_FUTURE: TimeDelta = TimeDelta::days(1);

/// The records `local` should send: those the other side lacks or has in
/// another version.
pub(crate) fn needed(local: &Replica, theirs: &Manifest) -> Records {
    fn pick<T: Clone + Serialize>(
        mine: &[T],
        id: impl Fn(&T) -> Uuid,
        theirs: &[Summary],
    ) -> Vec<T> {
        let theirs: HashMap<Uuid, &str> = theirs.iter().map(|s| (s.id, s.hash.as_str())).collect();
        mine.iter()
            .filter(|r| theirs.get(&id(r)) != Some(&hex(&record_hash(*r)).as_str()))
            .cloned()
            .collect()
    }
    Records {
        entries: pick(&local.entries, |e: &Entry| e.id, &theirs.entries),
        profiles: pick(&local.profiles, |p: &Profile| p.id, &theirs.profiles),
    }
}

/// Rebuilds the other side's full replica from its manifest, the records it
/// sent, and our own copies of the records that are the same on both sides.
/// Every record must match its hash in the manifest. `pc_time` is the clock
/// the merge prunes by.
pub(crate) fn reconstruct(
    local: &Replica,
    theirs: Manifest,
    records: Records,
    vault_id: Option<Uuid>,
    pc_time: DateTime<Utc>,
) -> Result<Replica, SyncError> {
    fn build<T: Clone + Serialize>(
        summaries: &[Summary],
        received: Vec<T>,
        mine: &[T],
        id: impl Fn(&T) -> Uuid,
    ) -> Result<Vec<T>, SyncError> {
        if summaries.len() > MAX_RECORDS {
            return Err(SyncError::protocol("too many records"));
        }
        let wanted: HashMap<Uuid, &str> =
            summaries.iter().map(|s| (s.id, s.hash.as_str())).collect();
        if wanted.len() != summaries.len() {
            return Err(SyncError::protocol("duplicate id in manifest"));
        }
        let mut got: HashMap<Uuid, T> = HashMap::new();
        for r in received {
            let rid = id(&r);
            match wanted.get(&rid) {
                Some(hash) if *hash == hex(&record_hash(&r)) => {}
                Some(_) => return Err(SyncError::protocol("record doesn't match its hash")),
                None => return Err(SyncError::protocol("record not in manifest")),
            }
            if got.insert(rid, r).is_some() {
                return Err(SyncError::protocol("record sent twice"));
            }
        }
        let mine: HashMap<Uuid, &T> = mine.iter().map(|r| (id(r), r)).collect();
        summaries
            .iter()
            .map(|s| match got.remove(&s.id) {
                Some(r) => Ok(r),
                None => mine
                    .get(&s.id)
                    .filter(|r| hex(&record_hash(**r)) == s.hash)
                    .map(|r| (*r).clone())
                    .ok_or_else(|| SyncError::protocol("a record was listed but not sent")),
            })
            .collect()
    }
    let remote = Replica {
        vault_id,
        entries: build(&theirs.entries, records.entries, &local.entries, |e| e.id)?,
        profiles: build(&theirs.profiles, records.profiles, &local.profiles, |p| {
            p.id
        })?,
        deleted_entries: theirs.deleted_entries,
        deleted_profiles: theirs.deleted_profiles,
    };
    check_replica(local, &remote, pc_time)?;
    Ok(remote)
}

/// Checks a replica from a device we don't control before it's merged into
/// `local`: what a paired phone sent, or the file another PC wrote to a cloud
/// folder. It must look like a vault this code would write, stay within the
/// size limits, date no deletion more than a day past `now` (the clock the
/// merge prunes by) and carry no `rev` far beyond ours.
pub fn check_replica(
    local: &Replica,
    remote: &Replica,
    now: DateTime<Utc>,
) -> Result<(), SyncError> {
    if remote.entries.len() + remote.profiles.len() > MAX_RECORDS {
        return Err(SyncError::protocol("too many records"));
    }
    if remote.deleted_entries.len() + remote.deleted_profiles.len() > MAX_RECORDS {
        return Err(SyncError::protocol("too many deletion records"));
    }
    let latest = now + MAX_FUTURE;
    if (remote.deleted_entries.iter())
        .chain(&remote.deleted_profiles)
        .any(|t| t.deleted_at > latest)
    {
        return Err(SyncError::protocol(
            "invalid data: a deletion dated in the future",
        ));
    }
    validate(remote)?;
    check_revs(local, remote)
}

/// A `rev` counts the edits to one record, so no honest device is ever this
/// far ahead of us on a single record.
const MAX_REV_LEAD: u64 = 1_000_000;

/// Refuses a replica with a `rev` far beyond ours. The higher `rev` wins a
/// merge, so a broken or hostile paired device could otherwise pin a record
/// (or its deletion) at a `rev` no later edit can beat.
fn check_revs(local: &Replica, remote: &Replica) -> Result<(), SyncError> {
    fn revs(r: &Replica) -> impl Iterator<Item = (Uuid, u64)> + '_ {
        let dead = r.deleted_entries.iter().chain(&r.deleted_profiles);
        (r.entries.iter().map(|e| (e.id, e.rev)))
            .chain(r.profiles.iter().map(|p| (p.id, p.rev)))
            .chain(dead.map(|t| (t.id, t.rev)))
    }
    let mut ours: HashMap<Uuid, u64> = HashMap::new();
    for (id, rev) in revs(local) {
        let known = ours.entry(id).or_default();
        *known = rev.max(*known);
    }
    for (id, rev) in revs(remote) {
        let known = ours.get(&id).copied().unwrap_or(0);
        if rev > known.saturating_add(MAX_REV_LEAD) {
            return Err(SyncError::protocol("invalid data: revision number"));
        }
    }
    Ok(())
}

fn invalid(what: &str) -> SyncError {
    SyncError::protocol(format!("invalid data: {what}"))
}

/// What the other side sent must look like a vault this code would write.
fn validate(r: &Replica) -> Result<(), SyncError> {
    let bad = |what: &str| Err(invalid(what));
    let mut size = TextSize::default();
    let mut ids = HashSet::new();
    for e in &r.entries {
        if !ids.insert(e.id) {
            return bad("duplicate entry");
        }
        if e.fields.len() > hide_core::entry::MAX_CUSTOM_FIELDS {
            return bad("too many fields");
        }
        size.entry(e)?;
    }
    let mut names = HashSet::new();
    for p in &r.profiles {
        if !ids.insert(p.id) || !names.insert(p.name.to_ascii_lowercase()) {
            return bad("duplicate profile");
        }
        if !is_valid_profile_name(&p.name) || !p.vars.iter().all(|v| is_valid_env_var(&v.env_var)) {
            return bad("profile names");
        }
        size.profile(p)?;
    }
    Ok(())
}

/// Adds up the text in received records, refusing any one text over
/// [`MAX_TEXT`], any list over [`MAX_LIST`] and a total over [`MAX_TOTAL_TEXT`].
#[derive(Default)]
struct TextSize {
    total: usize,
}

impl TextSize {
    fn text(&mut self, s: &str) -> Result<(), SyncError> {
        if s.len() > MAX_TEXT {
            return Err(invalid("text too long"));
        }
        self.total += s.len();
        if self.total > MAX_TOTAL_TEXT {
            return Err(invalid("too much text"));
        }
        Ok(())
    }

    fn texts<'a>(&mut self, list: impl ExactSizeIterator<Item = &'a str>) -> Result<(), SyncError> {
        if list.len() > MAX_LIST {
            return Err(invalid("list too long"));
        }
        list.into_iter().try_for_each(|s| self.text(s))
    }

    fn totp(&mut self, t: &TotpConfig) -> Result<(), SyncError> {
        self.text(&t.issuer)?;
        self.text(&t.account)?;
        self.text(t.secret.expose())
    }

    fn entry(&mut self, e: &Entry) -> Result<(), SyncError> {
        self.text(&e.title)?;
        self.texts(e.tags.iter().map(String::as_str))?;
        self.text(e.notes.expose())?;
        for f in &e.fields {
            self.text(&f.name)?;
            self.text(f.value.expose())?;
        }
        self.texts(e.history.iter().map(|h| h.value.expose()))?;
        match &e.kind {
            EntryKind::Password {
                username,
                password,
                urls,
                totp,
            } => {
                self.text(username)?;
                self.text(password.expose())?;
                self.texts(urls.iter().map(String::as_str))?;
                totp.as_ref().map_or(Ok(()), |t| self.totp(t))
            }
            EntryKind::ApiKey {
                provider,
                key: secret,
                env_var,
                scopes,
            }
            | EntryKind::Token {
                provider,
                token: secret,
                env_var,
                scopes,
            } => {
                self.text(provider)?;
                self.text(secret.expose())?;
                self.text(env_var.as_deref().unwrap_or_default())?;
                self.texts(scopes.iter().map(String::as_str))
            }
            EntryKind::Totp(t) => self.totp(t),
            EntryKind::Note { body } => self.text(body.expose()),
            EntryKind::Card {
                holder,
                number,
                expiry,
                cvv,
                pin,
                brand,
            } => [
                holder.as_str(),
                number.expose(),
                expiry,
                cvv.expose(),
                pin.expose(),
                brand,
            ]
            .into_iter()
            .try_for_each(|s| self.text(s)),
            EntryKind::Identity {
                full_name,
                email,
                phone,
                company,
                address1,
                address2,
                city,
                region,
                postal_code,
                country,
            } => [
                full_name,
                email,
                phone,
                company,
                address1,
                address2,
                city,
                region,
                postal_code,
                country,
            ]
            .into_iter()
            .try_for_each(|s| self.text(s)),
            EntryKind::SshKey {
                private_key,
                public_key,
                fingerprint,
                key_type,
            } => [private_key.expose(), public_key, fingerprint, key_type]
                .into_iter()
                .try_for_each(|s| self.text(s)),
            EntryKind::Passkey {
                rp_id,
                rp_name,
                user_name,
                user_display_name,
                user_handle,
                credential_id,
                private_key,
                sign_count: _,
            } => [
                rp_id.as_str(),
                rp_name,
                user_name,
                user_display_name,
                user_handle,
                credential_id,
                private_key.expose(),
            ]
            .into_iter()
            .try_for_each(|s| self.text(s)),
            EntryKind::FileKey { key, file_name, .. } => {
                self.text(key.expose())?;
                self.text(file_name)
            }
        }?;
        self.attachments(e)
    }

    /// Attachments are capped by count and size rather than [`MAX_TEXT`]: a
    /// full-size file is more than 1 MiB once in base64.
    fn attachments(&mut self, e: &Entry) -> Result<(), SyncError> {
        if e.attachments.len() > MAX_ATTACHMENTS_PER_ENTRY {
            return Err(invalid("too many attachments"));
        }
        for a in &e.attachments {
            self.text(&a.name)?;
            if a.data.len() > MAX_ATTACHMENT_DATA_LEN {
                return Err(invalid("attachment too large"));
            }
            self.total += a.data.len();
            if self.total > MAX_TOTAL_TEXT {
                return Err(invalid("too much text"));
            }
        }
        Ok(())
    }

    fn profile(&mut self, p: &Profile) -> Result<(), SyncError> {
        self.text(&p.name)?;
        self.text(&p.description)?;
        if p.vars.len() > MAX_LIST {
            return Err(invalid("list too long"));
        }
        for v in &p.vars {
            self.text(&v.env_var)?;
            self.text(v.field.as_deref().unwrap_or_default())?;
        }
        Ok(())
    }
}

pub(crate) fn options(pc_time: DateTime<Utc>) -> MergeOptions {
    MergeOptions {
        prune_before: Some(pc_time - TOMBSTONE_TTL),
    }
}

pub(crate) fn merge(
    local: &Replica,
    remote: &Replica,
    pc_time: DateTime<Utc>,
) -> Result<(Replica, MergeReport), SyncError> {
    merge::merge(local, remote, options(pc_time)).map_err(|e| match e {
        MergeError::DifferentVault => SyncError::DifferentVault,
    })
}

/// Saves `merged`. If the vault changed since `base` was read (an edit made
/// during the sync), that change is merged in rather than overwritten.
/// Returns what was saved; `None` if the vault locked meanwhile.
pub(crate) fn save(
    store: &dyn crate::SyncStore,
    base: &Replica,
    merged: &Replica,
    pc_time: DateTime<Utc>,
) -> Result<Option<Replica>, SyncError> {
    let mut failure = None;
    let saved = store.update(&mut |current| {
        if current == base {
            return merged.clone();
        }
        match merge::merge(current, merged, options(pc_time)) {
            Ok((m, _)) => m,
            Err(e) => {
                failure = Some(e);
                current.clone()
            }
        }
    })?;
    if failure.is_some() {
        return Err(SyncError::DifferentVault);
    }
    Ok(saved)
}

pub(crate) fn hash_hex(r: &Replica) -> String {
    hex(&r.content_hash())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_differing_records_travel_and_rebuild_exactly() {
        let shared = Entry::note("Shared", "1");
        let mut changed_here = Entry::note("Changed", "a");
        let mut changed_there = changed_here.clone();
        changed_here.rev = 2;
        changed_there.rev = 3;
        let only_there = Entry::note("Only there", "x");
        let here = Replica {
            entries: vec![shared.clone(), changed_here.clone()],
            ..Default::default()
        };
        let there = Replica {
            entries: vec![shared.clone(), changed_there.clone(), only_there.clone()],
            ..Default::default()
        };
        let to_here = needed(&there, &Manifest::of(&here));
        let titles: Vec<&str> = to_here.entries.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, ["Changed", "Only there"]);
        let rebuilt = reconstruct(&here, Manifest::of(&there), to_here, None, Utc::now()).unwrap();
        assert_eq!(rebuilt, there);
    }

    #[test]
    fn revs_far_beyond_ours_are_refused() {
        let mut mine = Entry::note("Bank", "1");
        mine.rev = 4;
        let here = Replica {
            entries: vec![mine.clone()],
            ..Default::default()
        };
        let rebuild = |there: &Replica| {
            reconstruct(
                &here,
                Manifest::of(there),
                needed(there, &Manifest::of(&here)),
                None,
                Utc::now(),
            )
        };

        // A busy other device is fine, for a record we have and for a new one.
        let mut edited = mine.clone();
        edited.rev = 4 + MAX_REV_LEAD;
        let mut new = Entry::note("New", "x");
        new.rev = MAX_REV_LEAD;
        let busy = Replica {
            entries: vec![edited, new],
            ..Default::default()
        };
        assert!(rebuild(&busy).is_ok());

        // An entry no later edit could ever beat.
        let mut pinned = mine.clone();
        pinned.rev = u64::MAX;
        let hostile = Replica {
            entries: vec![pinned],
            ..Default::default()
        };
        assert!(matches!(rebuild(&hostile), Err(SyncError::Protocol(_))));

        // The same for a deletion.
        let mut gone = hide_core::merge::Tombstone::of_entry(&mine, mine.updated);
        gone.rev = 5 + MAX_REV_LEAD;
        let wiping = Replica {
            deleted_entries: vec![gone],
            ..Default::default()
        };
        assert!(matches!(rebuild(&wiping), Err(SyncError::Protocol(_))));
    }

    fn rebuild_new(there: &Replica, now: DateTime<Utc>) -> Result<Replica, SyncError> {
        let here = Replica::default();
        reconstruct(
            &here,
            Manifest::of(there),
            needed(there, &Manifest::of(&here)),
            None,
            now,
        )
    }

    #[test]
    fn deletions_dated_far_ahead_are_refused() {
        let now = Utc::now();
        let e = Entry::note("N", "1");
        let at = |deleted_at| Replica {
            deleted_entries: vec![hide_core::Tombstone::of_entry(&e, deleted_at)],
            ..Default::default()
        };
        // A phone whose clock runs a few hours fast is fine.
        assert!(rebuild_new(&at(now + TimeDelta::hours(5)), now).is_ok());
        let err = rebuild_new(&at(now + TimeDelta::days(400)), now).unwrap_err();
        assert!(err.to_string().contains("future"), "{err}");
        // The same for profiles.
        let p = Profile::new("dev");
        let profiles = Replica {
            deleted_profiles: vec![hide_core::Tombstone::of_profile(
                &p,
                now + MAX_FUTURE + TimeDelta::minutes(1),
            )],
            ..Default::default()
        };
        assert!(rebuild_new(&profiles, now).is_err());
    }

    #[test]
    fn oversized_text_is_refused() {
        let now = Utc::now();
        let one = |e: Entry| Replica {
            entries: vec![e],
            ..Default::default()
        };
        // A big note is fine...
        assert!(rebuild_new(&one(Entry::note("Cert", "x".repeat(MAX_TEXT))), now).is_ok());
        // ...one over the limit isn't, wherever the text is.
        let huge = "x".repeat(MAX_TEXT + 1);
        assert!(rebuild_new(&one(Entry::note("Cert", huge.as_str())), now).is_err());
        assert!(rebuild_new(&one(Entry::note(huge.as_str(), "1")), now).is_err());
        let mut tagged = Entry::note("Tags", "1");
        tagged.tags = vec!["t".into(); MAX_LIST + 1];
        assert!(rebuild_new(&one(tagged), now).is_err());
        let mut login = Entry::password("Site", "me", "pw");
        if let EntryKind::Password { urls, .. } = &mut login.kind {
            urls.push(huge.clone());
        }
        assert!(rebuild_new(&one(login), now).is_err());
        let mut p = Profile::new("dev");
        p.description = huge.clone();
        let profiles = Replica {
            profiles: vec![p],
            ..Default::default()
        };
        assert!(rebuild_new(&profiles, now).is_err());

        // Many texts each within the limit, adding up to too much.
        let many = Replica {
            entries: (0..=MAX_TOTAL_TEXT / MAX_TEXT)
                .map(|i| Entry::note(format!("N{i}"), "x".repeat(MAX_TEXT)))
                .collect(),
            ..Default::default()
        };
        let err = rebuild_new(&many, now).unwrap_err();
        assert!(err.to_string().contains("too much text"), "{err}");
    }

    #[test]
    fn full_size_attachments_are_admitted() {
        use hide_core::attachment::{MAX_ATTACHMENT_SIZE, MAX_ATTACHMENTS_PER_ENTRY};
        let now = Utc::now();
        let full = vec![0xa5u8; MAX_ATTACHMENT_SIZE as usize];
        // One entry at the per-entry cap, every file at the per-file cap.
        let mut e = Entry::note("Scans", "x");
        for i in 0..MAX_ATTACHMENTS_PER_ENTRY {
            e.add_attachment(&format!("{i}.bin"), &full).unwrap();
        }
        // A vault at the 25 MiB cap, beside some big notes.
        let mut entries = vec![e];
        for n in 0..2 {
            let mut more = Entry::note(format!("More {n}"), "x".repeat(MAX_TEXT));
            for i in 0..MAX_ATTACHMENTS_PER_ENTRY.min(25 - 10 * (n + 1)) {
                more.add_attachment(&format!("{i}.bin"), &full).unwrap();
            }
            entries.push(more);
        }
        let total: u64 = entries.iter().map(Entry::attachments_size).sum();
        assert_eq!(total, hide_core::attachment::MAX_ATTACHMENTS_TOTAL);
        let there = Replica {
            entries,
            ..Default::default()
        };
        let rebuilt = rebuild_new(&there, now).unwrap();
        assert_eq!(rebuilt, there);

        // Data longer than a full-size file is refused, and so are too many.
        let mut forged = Entry::note("Forged", "x");
        forged.add_attachment("a.bin", b"x").unwrap();
        forged.attachments[0].data = "A".repeat(MAX_ATTACHMENT_DATA_LEN + 4).into();
        let one = |e: Entry| Replica {
            entries: vec![e],
            ..Default::default()
        };
        let err = rebuild_new(&one(forged), now).unwrap_err();
        assert!(err.to_string().contains("attachment too large"), "{err}");
        let mut crowded = Entry::note("Crowded", "x");
        for i in 0..MAX_ATTACHMENTS_PER_ENTRY {
            crowded.add_attachment(&format!("{i}"), b"x").unwrap();
        }
        crowded.attachments.push(crowded.attachments[0].clone());
        assert!(rebuild_new(&one(crowded), now).is_err());
    }

    #[test]
    fn every_kind_is_size_checked() {
        let now = Utc::now();
        let huge = "x".repeat(MAX_TEXT + 1);
        let one = |e: Entry| Replica {
            entries: vec![e],
            ..Default::default()
        };
        let mut card = Entry::card("Visa", "Me", "4242 4242 4242 4242", "08/30", "123").unwrap();
        assert!(rebuild_new(&one(card.clone()), now).is_ok());
        if let EntryKind::Card { holder, .. } = &mut card.kind {
            *holder = huge.clone();
        }
        assert!(rebuild_new(&one(card), now).is_err());
        let mut id = Entry::identity("Me", "Ada", "ada@example.com");
        if let EntryKind::Identity { address2, .. } = &mut id.kind {
            *address2 = huge.clone();
        }
        assert!(rebuild_new(&one(id), now).is_err());
        let mut pk = Entry::new(
            "Site",
            EntryKind::passkey("example.com", "ada", "aGFuZGxl", "Y3JlZA", "a2V5"),
        );
        assert!(rebuild_new(&one(pk.clone()), now).is_ok());
        if let EntryKind::Passkey { credential_id, .. } = &mut pk.kind {
            *credential_id = huge.clone();
        }
        assert!(rebuild_new(&one(pk), now).is_err());
    }

    #[test]
    fn whole_replicas_are_checked_the_same_way() {
        // A replica read whole (from a cloud folder) rather than rebuilt
        // from a manifest gets the same checks.
        let now = Utc::now();
        let mine = Entry::note("Bank", "1");
        let here = Replica {
            entries: vec![mine.clone()],
            ..Default::default()
        };
        assert!(check_replica(&here, &here, now).is_ok());
        let twice = Replica {
            entries: vec![mine.clone(), mine.clone()],
            ..Default::default()
        };
        assert!(check_replica(&here, &twice, now).is_err());
        let mut pinned = mine.clone();
        pinned.rev = u64::MAX;
        let pinned = Replica {
            entries: vec![pinned],
            ..Default::default()
        };
        assert!(check_replica(&here, &pinned, now).is_err());
        let ahead = Replica {
            deleted_entries: vec![hide_core::Tombstone::of_entry(
                &mine,
                now + TimeDelta::days(30),
            )],
            ..Default::default()
        };
        assert!(check_replica(&here, &ahead, now).is_err());
    }

    #[test]
    fn tampered_or_missing_records_are_refused() {
        let e = Entry::note("N", "1");
        let there = Replica {
            entries: vec![e.clone()],
            ..Default::default()
        };
        let here = Replica::default();
        let manifest = Manifest::of(&there);
        let missing = reconstruct(
            &here,
            manifest.clone(),
            Records::default(),
            None,
            Utc::now(),
        );
        assert!(matches!(missing, Err(SyncError::Protocol(_))));
        let mut forged = e.clone();
        forged.title = "Forged".into();
        let records = Records {
            entries: vec![forged],
            profiles: vec![],
        };
        assert!(reconstruct(&here, manifest.clone(), records, None, Utc::now()).is_err());
        let twice = Records {
            entries: vec![e.clone(), e],
            profiles: vec![],
        };
        assert!(reconstruct(&here, manifest, twice, None, Utc::now()).is_err());
    }
}
