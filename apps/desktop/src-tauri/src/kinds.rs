//! The entry types added in 0.10 as the form saves them: cards, identities
//! and SSH keys are made and edited by hand; passkeys and file keys are made
//! by HideOS itself, so only their title, tags, notes and fields can change.

use hide_core::{Entry, EntryKind};

use crate::dto::{CardInput, CmdResult, CommandError, EntryInput, IdentityDto};

/// Types the form can't create.
const MADE_BY_HIDEOS: &[&str] = &["passkey", "file_key"];

/// Whether `kind` names one of these types (they don't all have a secret).
pub(crate) fn handles(kind: &str) -> bool {
    matches!(kind, "card" | "identity" | "ssh_key") || MADE_BY_HIDEOS.contains(&kind)
}

/// A new entry's kind. `secret` is a card's number or an SSH private key.
pub(crate) fn new_kind(input: &EntryInput, secret: &str) -> CmdResult<EntryKind> {
    match input.kind.as_str() {
        "card" => {
            let none = CardInput::default();
            let c = input.card.as_ref().unwrap_or(&none);
            Ok(EntryKind::card(
                &c.holder,
                secret,
                &c.expiry,
                c.cvv.as_deref().unwrap_or(""),
                c.pin.as_deref().unwrap_or(""),
            )?)
        }
        "identity" => Ok(identity(input.identity.as_ref())),
        "ssh_key" => match &input.ssh_generate {
            Some(comment) => {
                let pair = hide_core::ssh::generate_ed25519(comment)?;
                Ok(EntryKind::ssh_key(pair.private_key.expose(), "")?)
            }
            None => Ok(EntryKind::ssh_key(
                secret,
                input.public_key.as_deref().unwrap_or(""),
            )?),
        },
        _ => Err(CommandError::Invalid(
            "HideOS makes these entries itself; they can't be added by hand.".into(),
        )),
    }
}

fn identity(input: Option<&IdentityDto>) -> EntryKind {
    let default = IdentityDto::default();
    let i = input.unwrap_or(&default);
    let t = |s: &str| s.trim().to_owned();
    EntryKind::Identity {
        full_name: t(&i.full_name),
        email: t(&i.email),
        phone: t(&i.phone),
        company: t(&i.company),
        address1: t(&i.address1),
        address2: t(&i.address2),
        city: t(&i.city),
        region: t(&i.region),
        postal_code: t(&i.postal_code),
        country: t(&i.country),
    }
}

/// The checked new kind for an edit, built before the vault is touched so a
/// bad value rejects the whole save. `secret` is a new card number or private
/// key; `None` keeps the stored one.
pub(crate) struct Edit(Option<EntryKind>);

pub(crate) fn prepare(
    existing: &Entry,
    input: &EntryInput,
    secret: Option<&str>,
) -> CmdResult<Edit> {
    let kind = match &existing.kind {
        // Without the card's parts (e.g. a favorite toggle) they stay as they are.
        EntryKind::Card {
            holder,
            number,
            expiry,
            cvv,
            pin,
            ..
        } => {
            let c = input.card.as_ref();
            let keep =
                |new: Option<&String>, old: &str| new.map_or_else(|| old.to_owned(), String::clone);
            Some(EntryKind::card(
                &keep(c.map(|c| &c.holder), holder),
                secret.unwrap_or(number.expose()),
                &keep(c.map(|c| &c.expiry), expiry),
                &keep(c.and_then(|c| c.cvv.as_ref()), cvv.expose()),
                &keep(c.and_then(|c| c.pin.as_ref()), pin.expose()),
            )?)
        }
        EntryKind::Identity { .. } => input.identity.as_ref().map(|i| identity(Some(i))),
        EntryKind::SshKey {
            private_key,
            public_key,
            ..
        } => Some(EntryKind::ssh_key(
            secret.unwrap_or(private_key.expose()),
            input.public_key.as_deref().unwrap_or(public_key),
        )?),
        _ => None,
    };
    Ok(Edit(kind))
}

/// Applies a prepared edit. A new main secret goes through
/// [`Entry::set_primary_secret`] first, so the old one lands in history.
pub(crate) fn apply(e: &mut Entry, edit: Edit) {
    let Some(kind) = edit.0 else {
        return;
    };
    // A stand-in entry, only to read the new kind's main secret.
    let new = Entry::new("", kind);
    e.set_primary_secret(new.primary_secret().clone());
    e.kind = new.kind;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(kind: &str) -> EntryInput {
        serde_json::from_value(serde_json::json!({
            "id": null, "kind": kind, "title": "T", "expiresAt": null,
            "secret": null, "notes": null, "username": null, "provider": null,
            "envVar": null, "issuer": null, "account": null,
        }))
        .unwrap()
    }

    #[test]
    fn a_card_edit_keeps_what_isnt_sent_and_records_the_old_number() {
        let mut e = Entry::card("Visa", "Ada", "4242424242424242", "08/30", "123").unwrap();
        let mut i = input("card");
        i.card = Some(CardInput {
            holder: " Ada L ".into(),
            expiry: "9/31".into(),
            cvv: None,
            pin: Some("1234".into()),
        });
        let edit = prepare(&e, &i, Some("5555 5555 5555 4444")).unwrap();
        apply(&mut e, edit);
        let EntryKind::Card {
            holder,
            number,
            expiry,
            cvv,
            pin,
            brand,
        } = &e.kind
        else {
            unreachable!()
        };
        assert_eq!(holder, "Ada L");
        assert_eq!(number.expose(), "5555555555554444");
        assert_eq!((expiry.as_str(), brand.as_str()), ("09/31", "mastercard"));
        assert_eq!((cvv.expose(), pin.expose()), ("123", "1234"));
        assert_eq!(e.history[0].value.expose(), "4242424242424242");

        // A bad value is refused before anything changes.
        i.card.as_mut().unwrap().expiry = "13/31".into();
        assert!(prepare(&e, &i, None).is_err());
    }

    #[test]
    fn ssh_keys_and_identities() {
        let mut i = input("identity");
        i.identity = Some(IdentityDto {
            full_name: " Ada ".into(),
            ..Default::default()
        });
        let kind = new_kind(&i, "").unwrap();
        assert!(matches!(&kind, EntryKind::Identity { full_name, .. } if full_name == "Ada"));
        assert!(new_kind(&input("ssh_key"), "not a key").is_err());
        let mut generate = input("ssh_key");
        generate.ssh_generate = Some("Laptop".into());
        let kind = new_kind(&generate, "").unwrap();
        assert!(
            matches!(&kind, EntryKind::SshKey { key_type, public_key, .. }
                if key_type == "ssh-ed25519" && public_key.ends_with(" Laptop"))
        );
        assert!(new_kind(&input("passkey"), "x").is_err());
        assert!(handles("passkey") && handles("card") && !handles("note"));
    }
}
