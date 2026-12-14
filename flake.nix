{
  description = "sbom-attest: fail CI when a published SBOM disagrees with Cargo.lock, the compiled crate graph or vendored C/C++";

  inputs.nixpkgs.url = "https://flakehub.com/f/NixOS/nixpkgs/0.1";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      cargo = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package;
    in
    {
      packages = forAllSystems (pkgs: rec {
        sbom-attest = pkgs.rustPlatform.buildRustPackage {
          pname = "sbom-attest";
          version = cargo.version;
          src = ./.;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "--bin" "sbom-attest" ];
          # nixpkgs asks aws-lc-sys (rustls, via ureq) for a system AWS-LC by default;
          # build the vendored copy instead, as cargo install does.
          env.AWS_LC_SYS_USE_SYSTEM = "0";
          # CI runs the test suite (cargo test); this build only compiles the CLI.
          doCheck = false;
          meta = {
            description = cargo.description;
            homepage = "https://github.com/Mattbusel/sbom-attest";
            license = with pkgs.lib.licenses; [ mit asl20 ];
            mainProgram = "sbom-attest";
          };
        };
        default = sbom-attest;
      });
    };
}
