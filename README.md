<img src="icon.svg" alt="" width="96" height="96">

# APK Wrapper

> Most of the code and the documentation in this repository were written with AI tools.

A Rust crate that makes a signed Tizen package (TPK) from an Android app. The package starts the app in the [Android Translation Layer](https://github.com/TizenForge/android-translation-layer) (ATL) on a Samsung Tizen TV.

`tizenforge install app.apk` uses the crate on the PC. TizenForge System uses it on the TV, when you install an APK from an app store in ATL. ATL uses its tools for `lib.wrapApk` and for its desktop build. The crate makes the same files as `nix/tv/wrap.nix` of ATL, but without odex files. The TV compiles the app after the install.

## What it does

- `App::open` reads an untrusted base APK and its split APKs, and verifies their signatures with the APK signature schemes v1, v2 and v3, as Android 12 does.
- `decide` applies the install rules of Android: the minimum SDK, the ABIs, and the signers and the version code of an installed app.
- `build` writes the signed package. The caller gives the signing keys through the trait `PackageKey`.
- `sign_package` signs a finished package with other keys.

The package has the app as `shared/res/app/<package>.apk`, and `shared/res/app/apk.json` with the version code and the signers for the rules of the next update. The documentation of `Installed` describes the format. The manifest metadata `http://tizenforge.github.io/metadata/apk.package` has the package name of the APK. The banner of the app is `shared/res/<package>.png`. When the banner is the TV banner of the app, the square app icon is `shared/res/<package>-icon.png` beside it.

The Tizen package ID is the Android package name, for example `org.smarttube.stable`. `package_id` refuses a name with more than 127 characters, because Tizen does not accept a longer package ID. The file `shared/res/app/apk.json` and the manifest metadata `http://tizenforge.github.io/metadata/apk.package` mark a package as a wrapper.

## Tools

`nix build` gives four tools, which are the examples of the crate:

| Tool | Use |
| --- | --- |
| `apk-wrap <apk>[,<split>...] [<output> <TizenForge.Loader.dll> <libtfloader.so> <atl root> <key folder> [<ART option>...]]` | Verify an app, and with more arguments, write its signed package |
| `apk-signers <apk>[,<split>...]` | Print the verified signers in the format of `apk.json` |
| `apk-icon <apk>[,<split>...] <output> [<square output>]` | Write the banner or the icon of the app as a PNG file |
| `apk-install <folder> <op> <target> [<sha256>]` | The installer of the ATL desktop build, with the rules of the installer on the TV |

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
nix flake check
```

The tests use the APKs in `tests/fixtures`. The check `wrapper-compare` of ATL compares the package of this crate with the package of `nix/tv/wrap.nix`.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
