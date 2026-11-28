//! Cards and identities for the extension's payment and address forms.
//! Neither is tied to a site, so any page may list them, but a list only
//! says enough to pick one: a card's brand, last 4 digits and holder, an
//! identity's label. The values leave only in a fill reply, and a card's PIN
//! never does.

use hide_agent::{
    ErrorCode,
    browser::{BrowserCard, BrowserIdentity, CardFillResult, IdentityFillResult},
};
use hide_core::{Entry, EntryKind, Uuid, Vault, card};

use super::{BrowserError, site::Site};

/// Parses the page URL of a card request: `https:` only.
pub(crate) fn card_page(url: &str) -> Result<Site, BrowserError> {
    match Site::page(url) {
        Some(page) if page.is_https() => Ok(page),
        _ => Err(BrowserError::new(
            ErrorCode::Invalid,
            "Cards are only filled on https pages.",
        )),
    }
}

/// `Visa`, `Mastercard`, …, for a stored brand; "Card" if unknown.
pub(crate) fn brand_name(brand: &str) -> &'static str {
    match brand {
        "visa" => "Visa",
        "mastercard" => "Mastercard",
        "amex" => "American Express",
        "discover" => "Discover",
        "jcb" => "JCB",
        "diners" => "Diners Club",
        "unionpay" => "UnionPay",
        "maestro" => "Maestro",
        "mir" => "Mir",
        _ => "Card",
    }
}

/// Most recently used first, then by title.
fn sorted(mut found: Vec<&Entry>) -> Vec<&Entry> {
    found.sort_by(|a, b| {
        b.last_used
            .cmp(&a.last_used)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    found
}

/// The vault's cards; `approved` says whether this browser may fill cards
/// on the page's site without asking.
pub(crate) fn card_list(vault: &Vault, approved: bool) -> Vec<BrowserCard> {
    let cards = vault
        .entries()
        .iter()
        .filter(|e| matches!(e.kind, EntryKind::Card { .. }))
        .collect();
    sorted(cards)
        .into_iter()
        .filter_map(|e| match &e.kind {
            EntryKind::Card {
                holder,
                number,
                brand,
                ..
            } => Some(BrowserCard {
                id: e.id,
                brand: brand.clone(),
                last4: card::last_four(number.expose()).to_owned(),
                holder: holder.clone(),
                needs_approval: !approved,
            }),
            _ => None,
        })
        .collect()
}

fn find(vault: &Vault, id: Uuid) -> Result<&Entry, BrowserError> {
    vault
        .get(id)
        .ok_or_else(|| BrowserError::new(ErrorCode::NotFound, "That entry no longer exists."))
}

/// What a `card_fill` would hand out, for the approval dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CardTarget {
    pub(crate) title: String,
    /// `Visa ending in 4242`.
    pub(crate) label: String,
}

/// Checks a `card_fill` without doing it.
pub(crate) fn card_target(vault: &Vault, id: Uuid) -> Result<CardTarget, BrowserError> {
    let entry = find(vault, id)?;
    let EntryKind::Card { number, brand, .. } = &entry.kind else {
        return Err(BrowserError::new(
            ErrorCode::Mismatch,
            "That entry isn't a card.",
        ));
    };
    Ok(CardTarget {
        title: entry.title.clone(),
        label: format!(
            "{} ending in {}",
            brand_name(brand),
            card::last_four(number.expose())
        ),
    })
}

/// A card's holder, number, expiry, security code and brand (never its PIN);
/// records the use.
pub(crate) fn card_fill(vault: &mut Vault, id: Uuid) -> Result<CardFillResult, BrowserError> {
    card_target(vault, id)?;
    let result = match &find(vault, id)?.kind {
        EntryKind::Card {
            holder,
            number,
            expiry,
            cvv,
            brand,
            pin: _,
        } => CardFillResult {
            holder: holder.clone(),
            number: number.clone(),
            expiry: expiry.clone(),
            cvv: cvv.clone(),
            brand: brand.clone(),
        },
        _ => return Err(BrowserError::internal("Not a card.")),
    };
    vault.mark_used(id)?;
    Ok(result)
}

/// What an identity is listed as: its title, else the name in it.
fn identity_label(entry: &Entry) -> String {
    let title = entry.title.trim();
    if !title.is_empty() {
        return title.to_owned();
    }
    match &entry.kind {
        EntryKind::Identity { full_name, .. } if !full_name.trim().is_empty() => {
            full_name.trim().to_owned()
        }
        _ => "Identity".to_owned(),
    }
}

/// The vault's identities, by label.
pub(crate) fn identity_list(vault: &Vault) -> Vec<BrowserIdentity> {
    let found = vault
        .entries()
        .iter()
        .filter(|e| matches!(e.kind, EntryKind::Identity { .. }))
        .collect();
    sorted(found)
        .into_iter()
        .map(|e| BrowserIdentity {
            id: e.id,
            label: identity_label(e),
        })
        .collect()
}

/// An identity's fields, with its title; records the use.
pub(crate) fn identity_fill(
    vault: &mut Vault,
    id: Uuid,
) -> Result<(String, IdentityFillResult), BrowserError> {
    let entry = find(vault, id)?;
    let EntryKind::Identity {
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
    } = &entry.kind
    else {
        return Err(BrowserError::new(
            ErrorCode::Mismatch,
            "That entry isn't an identity.",
        ));
    };
    let result = IdentityFillResult {
        full_name: full_name.clone(),
        email: email.clone(),
        phone: phone.clone(),
        company: company.clone(),
        address1: address1.clone(),
        address2: address2.clone(),
        city: city.clone(),
        region: region.clone(),
        postal_code: postal_code.clone(),
        country: country.clone(),
    };
    let title = identity_label(entry);
    vault.mark_used(id)?;
    Ok((title, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brands_have_names() {
        assert_eq!(brand_name("amex"), "American Express");
        assert_eq!(brand_name(""), "Card");
        assert_eq!(brand_name("something-new"), "Card");
    }

    #[test]
    fn cards_only_on_https() {
        assert!(card_page("https://shop.example/checkout").is_ok());
        for url in [
            "http://shop.example/",
            "http://localhost:3000/",
            "file:///x",
            "x",
        ] {
            assert_eq!(
                card_page(url).unwrap_err().code,
                ErrorCode::Invalid,
                "{url}"
            );
        }
    }
}
