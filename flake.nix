{
  description = "apk-wrapper: make a signed Tizen package from an Android APK";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (pkgs) lib;
      src = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./rustfmt.toml
          ./src
          ./examples
          ./tests
        ];
      };
      crate =
        args:
        pkgs.rustPlatform.buildRustPackage (
          {
            inherit src;
            cargoLock.lockFile = ./Cargo.lock;
          }
          // args
        );
    in
    {
      # The examples as tools: apk-wrap, apk-signers and apk-icon for lib.wrapApk of ATL, and apk-install for its desktop build.
      packages.${system}.default = crate {
        name = "tizenforge-apk-wrapper";
        buildPhase = "cargo build --offline --release --examples";
        installPhase = ''
          for tool in wrap signers icon install; do
            install -D target/release/examples/$tool $out/bin/apk-$tool
          done
        '';
        doCheck = false;
      };
      checks.${system}.default = crate {
        name = "tizenforge-apk-wrapper-check";
        nativeBuildInputs = [
          pkgs.clippy
          pkgs.rustfmt
        ];
        buildPhase = ''
          cargo fmt --check
          cargo clippy --offline --all-targets -- -D warnings
        '';
        checkPhase = "cargo test --offline";
        installPhase = "touch $out";
      };
      formatter.${system} = pkgs.nixfmt;
    };
}
