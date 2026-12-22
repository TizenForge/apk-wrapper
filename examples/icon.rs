//! Writes the icon of a verified app as a PNG file, as the System service puts it into the wrapper. `lib.wrapApk` uses it for
//! an APK without `icon`. It writes the TV banner if the APK has one. It writes no file when the banner and the icon are only XML.
//! With a second output, it also writes the app icon there when the first output is the banner.
//!
//! Usage: icon <apk>[,<split apk>...] <output> [<square output>]
use std::error::Error;
use std::fs::File;
use tizenforge_apk_wrapper::{App, Limits};

const USAGE: &str = "usage: icon <apk>[,<split apk>...] <output> [<square output>]";

fn main() -> Result<(), Box<dyn Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let (apks, output, square) = match &args[..] {
        [apks, output] => (apks, output, None),
        [apks, output, square] => (apks, output, Some(square)),
        _ => return Err(USAGE.into()),
    };
    let files = apks.split(',').map(File::open).collect::<Result<_, _>>()?;
    let app = App::open(files, &Limits::default())?;
    if let Some(png) = app.icon()? {
        std::fs::write(output, png)?;
    }
    if let (Some(square), Some(png)) = (square, app.square_icon()?) {
        std::fs::write(square, png)?;
    }
    Ok(())
}
