<img src="icon.svg" alt="" width="96" height="96">

# APK Wrapper

Turn an Android APK into a signed Tizen package. The Rust crate verifies the input, checks whether the update is allowed and builds a wrapper. The [Android Translation Layer](https://github.com/TizenForge/android-translation-layer) runs the app on the TV.

**Installing an app?** Use the [CLI guide](https://github.com/TizenForge/tizenforge#install-an-android-app). The library itself does not connect to a TV.

## Where the wrapper runs

| Caller | Role |
| --- | --- |
| TizenForge CLI on Linux | Builds the package for a PC install without root. |
| TizenForge System on the TV | Packages APKs from a store running under ATL. This requires TizenForge System. Its root helpers are optional. |
| ATL build tools | Use the wrapper for `lib.wrapApk` and desktop testing. |

The crate produces the same files as ATL’s `nix/tv/wrap.nix` except for odex files. The TV compiles the app after installation.

## What it does

- `App::open` reads an untrusted base APK and its split APKs, and verifies their signatures with the APK signature schemes v1, v2 and v3, as Android 12 does.
- `decide` applies the install rules of Android: the minimum SDK, the ABIs, and the signers and the version code of an installed app.
- `build` writes the signed package. The caller gives the signing keys through the trait `PackageKey`.
- `sign_package` signs a finished package with other keys.

The package has the app as `shared/res/app/<package>.apk`, and `shared/res/app/apk.json` with the version code and the signers for the rules of the next update. The documentation of `Installed` describes the format. The manifest metadata `http://tizenforge.github.io/metadata/apk.package` has the package name of the APK. The banner of the app is `shared/res/<package>.png`. When the banner is the TV banner of the app, the square app icon is `shared/res/<package>-icon.png` beside it.

The Tizen package ID is the Android package name, for example `org.smarttube.stable`. `package_id` refuses a name with more than 127 characters, because Tizen does not accept a longer package ID. The file `shared/res/app/apk.json` and the manifest metadata `http://tizenforge.github.io/metadata/apk.package` mark a package as a wrapper.

## Tools

To check an APK locally without installing anything, build the examples and pass only the APK path.

```sh
nix build
./result/bin/apk-wrap app.apk
```

For a split APK, supply the base file first and separate the paths with commas.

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

> Most of the code and the documentation in this repository were written with AI tools.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
