//! Who is on the other end of a pipe. Windows reports it when it accepts the
//! connection; the type itself is portable so the desktop app can name it on
//! every platform (only the Windows agent server creates one).

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Who is on the other end of the pipe, as reported by Windows (not the client).
#[derive(Clone, Debug, Default)]
pub struct ClientInfo {
    pub pid: Option<u32>,
    pub exe: Option<String>,
    /// Set once the client closes its end, e.g. its process exited while a
    /// handler was waiting for the user. Lets a handler give up early.
    pub hung_up: HangUp,
}

/// Whether the client has hung up; see [`ClientInfo::hung_up`].
#[derive(Clone, Debug, Default)]
pub struct HangUp(Arc<AtomicBool>);

impl HangUp {
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    pub(crate) fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}
