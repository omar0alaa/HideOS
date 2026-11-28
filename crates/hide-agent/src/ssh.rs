//! The SSH agent protocol (draft-miller-ssh-agent), as far as HideOS speaks
//! it: listing keys and signing with them. Adding, removing and locking keys,
//! extensions and everything else get `SSH_AGENT_FAILURE`.
//!
//! Each message is a big-endian `u32` length, a type byte and its contents.
//! Strings inside are length-prefixed the same way. These are pure functions;
//! the desktop app's pipe server is in [`crate::ssh_server`].

pub use hide_core::ssh::RsaHash;

/// The longest message read; a longer one ends the connection.
pub const MAX_MESSAGE_LEN: usize = 256 * 1024;
/// Connections served at once on each pipe; more are hung up on.
pub const MAX_CONNECTIONS: usize = 16;

/// Always served while the agent is on.
pub const PIPE_NAME: &str = r"\\.\pipe\hideos-ssh-agent";
/// Where Windows' own ssh looks by default. Served too when it's free, which
/// it is unless Windows' "OpenSSH Authentication Agent" service is running.
pub const OPENSSH_PIPE_NAME: &str = r"\\.\pipe\openssh-ssh-agent";

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

/// A key as the agent lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The public key in the SSH wire format.
    pub key: Vec<u8>,
    pub comment: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AgentRequest {
    RequestIdentities,
    Sign(SignRequest),
    /// Any other message, by its type. Refused.
    Unsupported(u8),
}

#[derive(Debug, PartialEq, Eq)]
pub struct SignRequest {
    /// The public key to sign with, in the SSH wire format.
    pub key: Vec<u8>,
    pub data: Vec<u8>,
    pub flags: u32,
}

impl SignRequest {
    /// The key's type, e.g. `ssh-ed25519`, from the start of its blob.
    pub fn key_type(&self) -> Option<&str> {
        let mut r = Reader(&self.key);
        std::str::from_utf8(r.string()?).ok()
    }

    /// The hash an RSA signature should use. `None` means plain `ssh-rsa`
    /// (SHA-1), which is refused. SHA-256 wins if both are asked for, as in
    /// OpenSSH's own agent.
    pub fn rsa_hash(&self) -> Option<RsaHash> {
        if self.flags & SSH_AGENT_RSA_SHA2_256 != 0 {
            Some(RsaHash::Sha256)
        } else if self.flags & SSH_AGENT_RSA_SHA2_512 != 0 {
            Some(RsaHash::Sha512)
        } else {
            None
        }
    }
}

/// A message that doesn't parse.
#[derive(Debug, PartialEq, Eq)]
pub struct Malformed;

/// Reads one message: the type byte and its contents, without the length.
pub fn decode(msg: &[u8]) -> Result<AgentRequest, Malformed> {
    let (&kind, rest) = msg.split_first().ok_or(Malformed)?;
    let mut r = Reader(rest);
    let request = match kind {
        SSH_AGENTC_REQUEST_IDENTITIES => AgentRequest::RequestIdentities,
        SSH_AGENTC_SIGN_REQUEST => AgentRequest::Sign(SignRequest {
            key: r.string().ok_or(Malformed)?.to_vec(),
            data: r.string().ok_or(Malformed)?.to_vec(),
            flags: r.u32().ok_or(Malformed)?,
        }),
        other => return Ok(AgentRequest::Unsupported(other)),
    };
    match r.0.is_empty() {
        true => Ok(request),
        false => Err(Malformed),
    }
}

/// The length a message's 4-byte prefix announces, or `None` past
/// [`MAX_MESSAGE_LEN`].
pub fn message_len(prefix: [u8; 4]) -> Option<usize> {
    let len = u32::from_be_bytes(prefix) as usize;
    (len <= MAX_MESSAGE_LEN).then_some(len)
}

/// `msg` with its length in front, ready to send.
pub fn frame(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 4);
    put_u32(&mut out, msg.len());
    out.extend_from_slice(msg);
    out
}

pub fn failure() -> Vec<u8> {
    vec![SSH_AGENT_FAILURE]
}

pub fn encode_identities(identities: &[Identity]) -> Vec<u8> {
    let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
    put_u32(&mut out, identities.len());
    for id in identities {
        put_string(&mut out, &id.key);
        put_string(&mut out, id.comment.as_bytes());
    }
    out
}

/// `signature` is `string algorithm, string blob`, as
/// [`hide_core::ssh::SigningKey::sign`] makes it.
pub fn encode_signature(signature: &[u8]) -> Vec<u8> {
    let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
    put_string(&mut out, signature);
    out
}

/// The answer to one message. `identities` are the keys on offer (none while
/// the vault is locked); `sign` asks the user and signs, or returns `None`.
/// A request to sign is refused before `sign` is asked if its key isn't on
/// offer, or if it's an RSA key and the client only wants SHA-1.
pub fn respond(
    msg: &[u8],
    identities: impl FnOnce() -> Vec<Identity>,
    sign: impl FnOnce(&SignRequest) -> Option<Vec<u8>>,
) -> Vec<u8> {
    match decode(msg) {
        Ok(AgentRequest::RequestIdentities) => encode_identities(&identities()),
        Ok(AgentRequest::Sign(request)) => {
            if request.key_type() == Some("ssh-rsa") && request.rsa_hash().is_none() {
                return failure();
            }
            if !identities().iter().any(|id| id.key == request.key) {
                return failure();
            }
            sign(&request).map_or_else(failure, |sig| encode_signature(&sig))
        }
        Ok(AgentRequest::Unsupported(_)) | Err(Malformed) => failure(),
    }
}

fn put_u32(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    put_u32(out, s.len());
    out.extend_from_slice(s);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    fn string(s: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, s);
        out
    }

    fn blob(key_type: &str) -> Vec<u8> {
        [string(key_type.as_bytes()), string(b"key bytes")].concat()
    }

    fn sign_msg(key: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let mut msg = vec![SSH_AGENTC_SIGN_REQUEST];
        msg.extend(string(key));
        msg.extend(string(data));
        msg.extend(flags.to_be_bytes());
        msg
    }

    fn offered() -> Vec<Identity> {
        ["ssh-ed25519", "ssh-rsa"]
            .map(|t| Identity {
                key: blob(t),
                comment: format!("{t} key"),
            })
            .to_vec()
    }

    #[test]
    fn decodes_requests() {
        assert_eq!(decode(&[11]), Ok(AgentRequest::RequestIdentities));
        let msg = sign_msg(b"k", b"data", 4);
        let Ok(AgentRequest::Sign(req)) = decode(&msg) else {
            panic!("not a sign request");
        };
        assert_eq!(
            (&req.key[..], &req.data[..], req.flags),
            (&b"k"[..], &b"data"[..], 4)
        );
        assert_eq!(decode(&[17, 1, 2]), Ok(AgentRequest::Unsupported(17)));
    }

    #[test]
    fn malformed_messages_are_refused() {
        assert_eq!(decode(&[]), Err(Malformed));
        let msg = sign_msg(b"k", b"data", 0);
        assert_eq!(decode(&msg[..msg.len() - 1]), Err(Malformed), "short flags");
        assert_eq!(
            decode(&[&msg[..], &[0]].concat()),
            Err(Malformed),
            "trailing byte"
        );
        assert_eq!(decode(&[11, 0]), Err(Malformed));
        // A string longer than the message.
        assert_eq!(decode(&[13, 0, 0, 0, 9, 1]), Err(Malformed));
        let never = |_: &SignRequest| -> Option<Vec<u8>> { panic!("asked to sign") };
        assert_eq!(respond(&[], Vec::new, never), failure());
        assert_eq!(respond(&[13, 0, 0, 0, 9, 1], offered, never), failure());
    }

    #[test]
    fn encodes_identities_and_signatures() {
        let ids = offered();
        let out = encode_identities(&ids);
        let mut r = Reader(&out[1..]);
        assert_eq!(out[0], SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(r.u32(), Some(2));
        assert_eq!(r.string(), Some(&ids[0].key[..]));
        assert_eq!(r.string(), Some(&b"ssh-ed25519 key"[..]));
        assert_eq!(r.string(), Some(&ids[1].key[..]));
        assert_eq!(r.string(), Some(&b"ssh-rsa key"[..]));
        assert!(r.0.is_empty());
        assert_eq!(encode_identities(&[]), vec![12, 0, 0, 0, 0]);
        assert_eq!(
            encode_signature(b"sig"),
            vec![14, 0, 0, 0, 3, b's', b'i', b'g']
        );
        assert_eq!(frame(&[5]), vec![0, 0, 0, 1, 5]);
    }

    #[test]
    fn message_length_is_capped() {
        assert_eq!(message_len([0, 0, 0, 1]), Some(1));
        assert_eq!(message_len([0, 4, 0, 0]), Some(MAX_MESSAGE_LEN));
        assert_eq!(message_len([0, 4, 0, 1]), None);
        assert_eq!(message_len([255; 4]), None);
    }

    #[test]
    fn rsa_flags() {
        let req = |flags| SignRequest {
            key: blob("ssh-rsa"),
            data: vec![],
            flags,
        };
        assert_eq!(req(0).key_type(), Some("ssh-rsa"));
        assert_eq!(req(0).rsa_hash(), None);
        assert_eq!(req(2).rsa_hash(), Some(RsaHash::Sha256));
        assert_eq!(req(4).rsa_hash(), Some(RsaHash::Sha512));
        assert_eq!(req(6).rsa_hash(), Some(RsaHash::Sha256));
    }

    #[test]
    fn lists_and_signs() {
        let never = |_: &SignRequest| -> Option<Vec<u8>> { panic!("asked to sign") };
        assert_eq!(
            respond(&[11], offered, never),
            encode_identities(&offered())
        );
        let msg = sign_msg(&blob("ssh-ed25519"), b"data", 0);
        let out = respond(&msg, offered, |req| {
            assert_eq!(req.data, b"data");
            Some(b"sig".to_vec())
        });
        assert_eq!(out, encode_signature(b"sig"));
        let msg = sign_msg(&blob("ssh-rsa"), b"data", SSH_AGENT_RSA_SHA2_512);
        assert_eq!(
            respond(&msg, offered, |_| Some(vec![1])),
            encode_signature(&[1])
        );
    }

    #[test]
    fn refusals() {
        let asked = Cell::new(false);
        let ask = |_: &SignRequest| {
            asked.set(true);
            None
        };
        // The user said no, or nobody answered.
        let msg = sign_msg(&blob("ssh-ed25519"), b"data", 0);
        assert_eq!(respond(&msg, offered, ask), failure());
        assert!(asked.take());

        let never = |_: &SignRequest| -> Option<Vec<u8>> { panic!("asked to sign") };
        // Locked: nothing on offer, so nothing to sign with.
        assert_eq!(respond(&[11], Vec::new, never), encode_identities(&[]));
        assert_eq!(respond(&msg, Vec::new, never), failure());
        // A key HideOS doesn't have.
        let other = sign_msg(&blob("ecdsa-sha2-nistp256"), b"data", 0);
        assert_eq!(respond(&other, offered, never), failure());
        // RSA with SHA-1.
        let sha1 = sign_msg(&blob("ssh-rsa"), b"data", 0);
        assert_eq!(respond(&sha1, offered, never), failure());
        // Adding, removing, locking, extensions.
        for kind in [17u8, 18, 19, 22, 25, 27] {
            assert_eq!(
                respond(&[kind, 0, 0, 0, 0], offered, never),
                failure(),
                "{kind}"
            );
        }
    }
}
