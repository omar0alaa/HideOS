//! The only HideOS code that talks to the internet, and only when the user
//! asks for a check:
//!
//! - [`hibp`] checks passwords against Have I Been Pwned's range API. Only the
//!   first 5 hex characters of each password's SHA-1 leave the machine.
//! - [`validate`] asks a key's own provider whether the key still works. Each
//!   provider's URL is hard-coded, so a key is only ever sent to its issuer.

pub mod hibp;
pub mod validate;

use std::{fmt, time::Duration};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetError(pub String);

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NetError {}

impl From<ureq::Error> for NetError {
    fn from(e: ureq::Error) -> Self {
        NetError(format!("network error: {e}"))
    }
}

/// Bodies we read are small JSON or HIBP range lists; refuse anything huge.
const MAX_BODY: u64 = 2 * 1024 * 1024;

fn agent() -> ureq::Agent {
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(15)))
            .user_agent(concat!("HideOS/", env!("CARGO_PKG_VERSION")))
            .build(),
    )
}

fn read_body(response: &mut ureq::http::Response<ureq::Body>) -> Result<String, NetError> {
    response
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
        .map_err(NetError::from)
}
