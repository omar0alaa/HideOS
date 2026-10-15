//! Clipboard helpers shared by the CLI and the desktop app.
//!
//! On Windows, copied secrets are flagged so they stay out of clipboard history
//! (Win+V), cloud clipboard sync, and clipboard monitoring tools.

use std::time::Duration;

use zeroize::Zeroizing;

pub use arboard::Error;

pub const DEFAULT_CLEAR_AFTER: Duration = Duration::from_secs(30);

pub fn copy_secret(secret: &str) -> Result<(), Error> {
    let mut clipboard = arboard::Clipboard::new()?;
    let set = clipboard.set();
    #[cfg(windows)]
    let set = {
        use arboard::SetExtWindows;
        set.exclude_from_history()
            .exclude_from_cloud()
            .exclude_from_monitoring()
    };
    set.text(secret)
}

/// Clears the clipboard only if it still holds `secret`, so we never wipe
/// something the user copied afterwards. Returns whether it was cleared.
pub fn clear_if_unchanged(secret: &str) -> Result<bool, Error> {
    let mut clipboard = arboard::Clipboard::new()?;
    let current = match clipboard.get_text() {
        Ok(text) => Zeroizing::new(text),
        // Empty or non-text clipboard: nothing of ours to clear.
        Err(Error::ContentNotAvailable) => return Ok(false),
        Err(e) => return Err(e),
    };
    if current.as_str() != secret {
        return Ok(false);
    }
    clipboard.clear()?;
    Ok(true)
}

/// The clipboard image as 8-bit greyscale `(width, height, pixels)`, or `None`
/// if the clipboard holds no image. Used to read 2FA QR codes from screenshots.
pub fn image_luma() -> Result<Option<(usize, usize, Vec<u8>)>, Error> {
    let mut clipboard = arboard::Clipboard::new()?;
    let image = match clipboard.get_image() {
        Ok(image) => image,
        Err(Error::ContentNotAvailable) => return Ok(None),
        Err(e) => return Err(e),
    };
    let luma = image
        .bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|px| {
            let [r, g, b] = [px[0], px[1], px[2]].map(u32::from);
            ((r * 299 + g * 587 + b * 114) / 1000) as u8
        })
        .collect();
    Ok(Some((image.width, image.height, luma)))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use windows_sys::Win32::System::DataExchange::{
        IsClipboardFormatAvailable, RegisterClipboardFormatW,
    };

    fn format_present(name: &str) -> bool {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let id = RegisterClipboardFormatW(wide.as_ptr());
            id != 0 && IsClipboardFormatAvailable(id) != 0
        }
    }

    /// Uses the real clipboard, so it's opt-in: `cargo test -p hide-clipboard -- --ignored`
    #[test]
    #[ignore]
    fn copied_secrets_are_kept_out_of_history_and_cloud() {
        let secret = "hideos-clipboard-self-test";
        copy_secret(secret).unwrap();
        for format in [
            "ExcludeClipboardContentFromMonitorProcessing",
            "CanIncludeInClipboardHistory",
            "CanUploadToCloudClipboard",
        ] {
            assert!(format_present(format), "{format} missing");
        }
        assert!(!clear_if_unchanged("something else").unwrap());
        assert!(clear_if_unchanged(secret).unwrap());
        assert!(!format_present("CanIncludeInClipboardHistory"), "cleared");
    }
}
