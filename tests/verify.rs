//! The fixtures come from tests/fixtures/make.sh, which signs them with apksigner.
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use tizenforge_apk_wrapper::{Action, ApkInfo, App, Device, Error, Installed, Limits, Refusal, Scheme, decide};

fn fixture(name: &str) -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap()
}

struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn verify(data: &[u8]) -> Result<App, Error> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = format!("{}-{}.apk", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let file = Temporary(Path::new(env!("CARGO_TARGET_TMPDIR")).join(name));
    fs::write(&file.0, data).unwrap();
    App::open(vec![File::open(&file.0).unwrap()], &Limits::default())
}

fn open(names: &[&str]) -> Result<App, Error> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let files = names.iter().map(|name| File::open(folder.join(format!("{name}.apk"))).unwrap());
    App::open(files.collect(), &Limits::default())
}

fn info(name: &str) -> ApkInfo {
    verify(&fixture(&format!("{name}.apk"))).unwrap_or_else(|e| panic!("{name}: {e}")).info().clone()
}

fn installed(name: &str) -> Installed {
    let info = info(name);
    Installed { package: info.package, version_code: info.version_code, signers: info.signers }
}

fn replace(data: &mut [u8], old: &[u8], new: &[u8]) {
    let at = data.windows(old.len()).position(|window| window == old).unwrap();
    data[at..at + new.len()].copy_from_slice(new);
}

fn assert_signature_error(data: &[u8], text: &str) {
    match verify(data).map(|apk| apk.info().clone()) {
        Err(Error::Signature(message)) => assert!(message.contains(text), "{message}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn reads_the_manifest_and_the_resources() {
    let apk = verify(&fixture("v2-v3.apk")).unwrap();
    let info = apk.info().clone();
    assert_eq!((info.package.as_str(), info.version_code, info.version_name.as_str()), ("org.example.Test", 7, "1.7"));
    assert_eq!((info.label.as_str(), info.min_sdk, info.target_sdk), ("Test & <App>", 21, 33));
    assert_eq!(info.abis, ["armeabi-v7a", "x86"]);
    let icon = apk.icon().unwrap().unwrap();
    assert_eq!(icon[16..20], 8u32.to_be_bytes(), "the icon with the highest density has 8 pixels");
}

#[test]
fn joins_the_splits_of_an_app() {
    let app = open(&["split-density", "split-abi", "split-base"]).unwrap();
    assert_eq!((app.info().package.as_str(), app.info().label.as_str()), ("org.example.Test", "Test & <App>"));
    assert_eq!(app.info().abis, ["armeabi-v7a"]);
    let names: Vec<_> = app.parts().iter().map(|part| part.file_name("base")).collect();
    assert_eq!(names, ["base.apk", "split_config.armeabi_v7a.apk", "split_config.xxhdpi.apk"]);
    let icon = app.icon().unwrap().unwrap();
    assert_eq!(icon[16..20], 12u32.to_be_bytes(), "the icon of the split has 12 pixels");
    assert_eq!(decide(app.info(), None, &Device::TV), Ok(Action::Install));
}

#[test]
fn refuses_wrong_splits() {
    for (names, text) in [
        (&["split-base"][..], "the other parts of the app are absent"),
        (&["split-abi"], "only a part of an app"),
        (&["split-base", "v2-v3"], "two base APKs"),
        (&["split-base", "split-abi", "split-abi"], "the same name"),
        (&["split-base", "split-abi-update"], "another app or version"),
        (&["split-base", "split-abi-ec"], "another signer"),
        (&[], "only a part of an app"),
    ] {
        let error = open(names).err().unwrap_or_else(|| panic!("{names:?} has no error")).to_string();
        assert!(error.contains(text), "{names:?}: {error}");
    }
}

#[test]
fn finds_the_signers() {
    let [old, new, ec, md5] = ["old.der", "new.der", "ec.der", "md5.der"].map(fixture);
    for (name, scheme, certificates, lineage) in [
        ("v1", Scheme::V1, vec![&old], vec![]),
        ("v1-ec", Scheme::V1, vec![&ec], vec![]),
        ("v1-md5", Scheme::V1, vec![&md5], vec![]),
        ("v1-v2", Scheme::V2, vec![&old], vec![]),
        ("v2-ec", Scheme::V2, vec![&ec], vec![]),
        ("v2-two", Scheme::V2, vec![&old, &ec], vec![]),
        ("v2-v3", Scheme::V3, vec![&old], vec![]),
        ("rotated", Scheme::V3, vec![&new], vec![&old, &new]),
        ("rotated-33", Scheme::V3, vec![&old], vec![]),
    ] {
        let signers = info(name).signers;
        assert_eq!(signers.scheme, scheme, "{name}");
        assert!(signers.certificates.iter().eq(certificates), "{name}");
        assert!(signers.lineage.iter().map(|entry| &entry.certificate).eq(lineage), "{name}");
    }
}

#[test]
fn refuses_a_removed_scheme() {
    assert_signature_error(&fixture("v1-target33.apk"), "API level 30");
    // Without the known number of its scheme, the block counts as absent.
    let mut data = fixture("v1-v2.apk");
    replace(&mut data, &0x7109871au32.to_le_bytes(), &[1, 2, 3, 4]);
    assert_signature_error(&data, "v2 or v3 was removed");
    let mut data = fixture("v2-v3.apk");
    replace(&mut data, &0xf05368c0u32.to_le_bytes(), &[1, 2, 3, 4]);
    assert_signature_error(&data, "v3 was removed");
}

#[test]
fn follows_the_rules_of_android() {
    let decide = |apk: &str, old: &str| decide(&info(apk), Some(&installed(old)), &Device::TV);
    assert_eq!(tizenforge_apk_wrapper::decide(&info("v1"), None, &Device::TV), Ok(Action::Install));
    assert_eq!(decide("v1", "v2-v3"), Ok(Action::Reinstall));
    assert_eq!(decide("rotated", "v2-v3"), Ok(Action::Update));
    assert_eq!(decide("rotated-33", "v2-v3"), Ok(Action::Update));
    assert_eq!(decide("rotated-no-data", "v2-v3"), Err(Refusal::OtherSigner));
    // The old key has no rollback capability by default.
    assert_eq!(decide("rotated-33", "rotated"), Err(Refusal::OtherSigner));
    assert_eq!(decide("v2-v3", "rotated-33"), Err(Refusal::Downgrade { installed: 8 }));
    assert_eq!(decide("v2-ec", "v2-v3"), Err(Refusal::OtherSigner));
    assert_eq!(decide("v2-v3", "v2-two"), Err(Refusal::OtherSigner));
    assert_eq!(decide("v2-two", "v2-two"), Ok(Action::Reinstall));
    let other = Installed { package: "org.example.test".into(), ..installed("v1") };
    assert_eq!(tizenforge_apk_wrapper::decide(&info("v1"), Some(&other), &Device::TV), Err(Refusal::OtherPackage));
    assert_eq!(tizenforge_apk_wrapper::decide(&info("v1"), None, &Device { sdk: 20, ..Device::TV }), Err(Refusal::MinSdk { needed: 21 }));
    assert_eq!(tizenforge_apk_wrapper::decide(&info("v1"), None, &Device { sdk: 31, abis: &["arm64-v8a"] }), Err(Refusal::Abi));
}

#[test]
fn keeps_the_signers_in_json() {
    for name in ["v1", "v2-two", "rotated"] {
        let app = installed(name);
        assert_eq!(Installed::from_json(&app.to_json()), Some(app));
    }
    for text in ["", "{}", r#"{"package":"a.b","version_code":1,"signers":{"scheme":2,"certificates":[],"lineage":[]}}"#] {
        assert_eq!(Installed::from_json(text), None);
    }
}

/// A changed APK gives an error, or the same app with the same signer if the byte has no effect, as in the padding.
#[test]
fn survives_damage() {
    for name in ["v1", "v2-v3", "rotated"] {
        let data = fixture(&format!("{name}.apk"));
        let wanted = format!("{:?}", info(name));
        let threads = std::thread::available_parallelism().map_or(4, usize::from);
        std::thread::scope(|scope| {
            for thread in 0..threads {
                let (data, wanted) = (&data, &wanted);
                scope.spawn(move || {
                    for at in (thread..data.len()).step_by(threads) {
                        assert!(verify(&data[..at]).is_err(), "{name} with {at} bytes");
                        let mut changed = data.clone();
                        changed[at] ^= [0xff, 0x01, 0x80][at % 3];
                        if let Ok(apk) = verify(&changed) {
                            assert_eq!(format!("{:?}", apk.info()), *wanted, "{name} with a change at {at}");
                        }
                    }
                });
            }
        });
    }
}

#[test]
fn refuses_bad_names() {
    let name = b"lib/x86/libtest.so";
    for other in [&b"lib/x86/../test.so"[..], b"/ib/x86/libtest.so", b"lib/x86\\libtest.so", b"lib/x86/./aaaaa.so"] {
        let mut data = fixture("v1.apk");
        for at in 0..data.len() - name.len() {
            if data[at..].starts_with(name) {
                data[at..at + name.len()].copy_from_slice(other);
            }
        }
        match verify(&data).map(|apk| apk.info().clone()) {
            Err(Error::Damaged(text)) => assert!(text.contains("is not safe"), "{text}"),
            result => panic!("{result:?}"),
        }
    }
    let mut data = fixture("v1.apk");
    for at in 0..data.len() - 13 {
        if data[at..].starts_with(b"res/") && data[at..].starts_with(b"res/drawable-mdpi-v4") {
            data[at + 13..at + 17].copy_from_slice(b"mdpi");
        }
        if data[at..].starts_with(b"res/drawable-xhdpi-v4") {
            data[at..at + 21].copy_from_slice(b"res/drawable-mdpi-v4/");
        }
    }
    assert!(verify(&data).is_err());
}

#[test]
fn obeys_the_limits() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1.apk");
    let default = Limits::default;
    for limits in [
        Limits { apk_size: 1000, ..default() },
        Limits { entries: 3, ..default() },
        Limits { entry_size: 100, ..default() },
        Limits { unpacked_size: 1000, ..default() },
    ] {
        assert!(matches!(App::open(vec![File::open(&path).unwrap()], &limits), Err(Error::Limit(_))), "{limits:?}");
    }
}
