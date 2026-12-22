apk-wrapper is the Rust crate that makes the Tizen package of an APK. [README.md](README.md) describes the API and the tools.

The APKs are untrusted input. Do not panic on bad input, and keep each limit of `Limits`. No function calls the TV or reads a file of the TV.

The package must stay equal to the package of `nix/tv/wrap.nix` of ATL. After a change of the package files, run the check `wrapper-compare` of ATL with this repository as its input `apk-wrapper`:

```sh
nix build ../android-translation-layer#checks.x86_64-linux.wrapper-compare --override-input apk-wrapper path:$PWD
```

Run `nix flake check` before a commit.
