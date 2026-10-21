//! Console subsystem on purpose: Chrome-family browsers start console hosts
//! hidden, and Firefox starts every host with `CREATE_NO_WINDOW`, so no
//! window appears, while stdin and stdout stay ordinary inherited pipes.

use std::{io, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let browser = hide_native_host::caller(&args);
    let clean = hide_native_host::run(
        &mut io::stdin().lock(),
        io::stdout(),
        &browser,
        hide_native_host::send_to_app,
        hide_native_host::EOF_GRACE,
    );
    // Returning ends any request still open past the grace period, which
    // closes its pipe connection; the app drops a pairing dialog for it.
    if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
