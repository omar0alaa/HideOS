//! Prints one passkey registration and one sign-in as JSON, in the shape a
//! browser hands to a website, for checking against an independent WebAuthn
//! server library:
//!
//! ```text
//! cargo run -p hide-core --example passkey_vectors > vectors.json
//! ```

use hide_core::passkey::{self, Page, b64url_encode};

fn main() {
    let rp_id = "example.com";
    let page = Page {
        origin: "https://login.example.com",
        cross_origin: false,
    };
    let register_challenge = [0x11u8; 32];
    let login_challenge = [0x22u8; 32];
    let user_handle = b"user-42";

    let (stored, reg) = passkey::register(rp_id, page, &register_challenge).unwrap();
    let assertion = passkey::assert(
        &stored.private_key,
        &stored.credential_id,
        user_handle,
        rp_id,
        page,
        &login_challenge,
    )
    .unwrap();

    let id = b64url_encode(&reg.credential_id);
    let json = serde_json::json!({
        "rpId": rp_id,
        "origin": page.origin,
        "registerChallenge": b64url_encode(&register_challenge),
        "loginChallenge": b64url_encode(&login_challenge),
        "registration": {
            "id": id,
            "rawId": id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": b64url_encode(&reg.client_data_json),
                "attestationObject": b64url_encode(&reg.attestation_object),
                "authenticatorData": b64url_encode(&reg.authenticator_data),
                "publicKey": b64url_encode(&reg.public_key),
                "publicKeyAlgorithm": passkey::ES256,
                "transports": ["internal"],
            },
        },
        "authentication": {
            "id": id,
            "rawId": id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": b64url_encode(&assertion.client_data_json),
                "authenticatorData": b64url_encode(&assertion.authenticator_data),
                "signature": b64url_encode(&assertion.signature),
                "userHandle": b64url_encode(&assertion.user_handle),
            },
        },
    });
    println!("{}", serde_json::to_string_pretty(&json).unwrap());
}
