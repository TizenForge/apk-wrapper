use std::fs::File;
use std::io::{self, Cursor, Seek, SeekFrom, Write};
use std::path::Path;
use tizenforge_apk_wrapper::{App, Error, Icon, KeyError, Keys, Limits, Options, PackageKey, Runtime, build, package_id, sign_package};

/// tests/wrapper.nix compares the signatures of real keys with those of loader.
struct FakeKey(Vec<Vec<u8>>);

impl PackageKey for FakeKey {
    fn certificates(&self) -> &[Vec<u8>] {
        &self.0
    }

    fn sign_sha512(&self, _: &[u8]) -> Result<Vec<u8>, KeyError> {
        if self.0.len() == 1 { Err(KeyError) } else { Ok(vec![0; 256]) }
    }
}

fn run(apks: &[&str], certificates: usize, output: impl Write + Seek) -> Result<tizenforge_apk_wrapper::Built, Error> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"));
    let files = apks.iter().map(|name| File::open(folder.join(format!("tests/fixtures/{name}.apk"))).unwrap());
    let app = App::open(files.collect(), &Limits::default())?;
    let file = folder.join("Cargo.toml");
    let runtime = Runtime { host_dll: &file, elf_loader: &file, atl_root: "/atl" };
    let key = FakeKey(vec![vec![0]; certificates]);
    build(&app, &Options { runtime, icon: Icon::FromApk, art_options: Vec::new() }, &Keys { author: &key, distributor: &key }, output)
}

#[test]
fn builds_a_package() {
    let mut output = Cursor::new(Vec::new());
    let built = run(&["v2-v3"], 2, &mut output).unwrap();
    assert_eq!((built.version.as_str(), built.label.as_str()), ("0.0.7", "Test & <App>"));
    assert_eq!(built.size, output.get_ref().len() as u64);
    assert_eq!(built.package_id, "org.example.Test");
}

#[test]
fn packs_the_splits() {
    let mut output = Cursor::new(Vec::new());
    let id = run(&["split-base", "split-abi", "split-density"], 2, &mut output).unwrap().package_id;
    for name in [&format!("{id}.apk"), "split_config.armeabi_v7a.apk", "split_config.xxhdpi.apk"] {
        let name = format!("shared/res/app/{name}");
        assert!(output.get_ref().windows(name.len()).any(|window| window == name.as_bytes()), "{name}");
    }
    assert!(output.get_ref().windows(22).any(|window| window == b"res/app/lib/libtest.so"));
}

#[test]
fn uses_the_android_package_name() {
    assert_eq!(package_id("org.example.Test").unwrap(), "org.example.Test");
    assert_eq!(package_id(&format!("org.{}", "a".repeat(123))).unwrap().len(), 127);
    assert!(matches!(package_id(&format!("org.{}", "a".repeat(124))), Err(Error::Unsupported(_))));
}

#[test]
fn reports_a_key_that_does_not_sign() {
    assert!(matches!(run(&["v2-v3"], 1, Cursor::new(Vec::new())), Err(Error::Key(KeyError))));
}

/// The caller cancels a build with an error of the output.
#[test]
fn stops_when_the_output_fails() {
    struct Cancelled;
    impl Write for Cancelled {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("cancelled"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Seek for Cancelled {
        fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
            Ok(0)
        }
    }
    assert!(matches!(run(&["v2-v3"], 2, Cancelled), Err(Error::Io(e)) if e.to_string() == "cancelled"));
}

#[test]
fn signs_a_package_again() {
    let mut first = tempfile();
    run(&["v2-v3"], 2, &mut first).unwrap();
    let key = FakeKey(vec![b"other".to_vec(); 2]);
    let mut output = Cursor::new(Vec::new());
    let size = sign_package(first, &Limits::default(), &Keys { author: &key, distributor: &key }, &mut output).unwrap();
    assert_eq!(size, output.get_ref().len() as u64);
    let count = |name: &[u8]| output.get_ref().windows(name.len()).filter(|window| *window == name).count();
    // Each file has its name in its header and in the directory.
    for name in ["author-signature.xml", "signature1.xml", "tizen-manifest.xml"] {
        assert_eq!(count(name.as_bytes()), 2, "{name}");
    }
}

fn tempfile() -> File {
    let path = std::env::temp_dir().join(format!("tizenforge-sign-{}", std::process::id()));
    let file = File::options().read(true).write(true).create_new(true).open(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    file
}
