{
  description = "Approval-gated command proxy suite";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        version = "0.0.1-alpha.0";
        rustTools = with pkgs; [
          rustc
          cargo
          clippy
          rustfmt
        ];
      in
      {
        packages = rec {
          default = proxyd-cmd;

          proxyd-cmd = pkgs.rustPlatform.buildRustPackage {
            pname = "proxyd-cmd";
            inherit version;
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;
            cargoBuildFlags = [ "--package" "proxyd-cmd" ];
            cargoTestFlags = [ "--workspace" ];
            nativeCheckInputs = [
              pkgs.curl
              pkgs.openssh
            ];
            meta = with pkgs.lib; {
              description = "Approval-gated command proxy daemon";
              homepage = "https://github.com/agent-proxyd/proxyd";
              license = licenses.agpl3Plus;
              maintainers = [ ];
            };
          };

          proxyd-minion = pkgs.rustPlatform.buildRustPackage {
            pname = "proxyd-minion";
            inherit version;
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;
            cargoBuildFlags = [ "--package" "proxyd-minion" ];
            meta = with pkgs.lib; {
              description = "One-shot worker for proxyd";
              homepage = "https://github.com/agent-proxyd/proxyd";
              license = licenses.agpl3Plus;
              maintainers = [ ];
            };
          };

          proxyd-auditor = pkgs.rustPlatform.buildRustPackage {
            pname = "proxyd-auditor";
            inherit version;
            src = ./.;
            cargoLock.lockFile = ./Cargo.lock;
            cargoBuildFlags = [ "--package" "proxyd-auditor" ];
            nativeCheckInputs = [ pkgs.openssh ];
            meta = with pkgs.lib; {
              description = "Logging OpenBao test provider for proxyd";
              homepage = "https://github.com/agent-proxyd/proxyd";
              license = licenses.agpl3Plus;
              maintainers = [ ];
            };
          };

          proxyd-cmd-image = pkgs.dockerTools.buildLayeredImage {
            name = "proxyd-cmd";
            tag = version;
            contents = [
              proxyd-cmd
              pkgs.cacert
              pkgs.curl
              pkgs.openssh
              pkgs.dockerTools.fakeNss
            ];
            config = {
              Entrypoint = [ "/bin/proxyd-cmd" ];
              ExposedPorts = {
                "8471/tcp" = { };
                "9091/tcp" = { };
              };
              User = "65534:65534";
            };
          };

          proxyd-auditor-image = pkgs.dockerTools.buildLayeredImage {
            name = "proxyd-auditor";
            tag = version;
            contents = [
              proxyd-auditor
              pkgs.cacert
              pkgs.curl
              pkgs.openssh
              pkgs.dockerTools.fakeNss
            ];
            config = {
              Entrypoint = [ "/bin/proxyd-auditor" ];
              ExposedPorts = {
                "8080/tcp" = { };
                "9091/tcp" = { };
              };
              User = "65534:65534";
            };
          };
        };

        devShells.default = pkgs.mkShell {
          buildInputs = rustTools ++ [ pkgs.git ];

          shellHook = ''
            echo "proxyd Dev Environment loaded."
            echo "Rust version: $(rustc --version)"
            # One Cargo target directory per repository, shared by every linked
            # worktree: <main checkout>/.git/cargo-target. A new worktree then
            # reuses the dependencies that are already built instead of
            # compiling all of them again, while separate repositories keep
            # separate directories and never wait on each other's lock. Left
            # alone when the caller chose a directory, and skipped outside a
            # git checkout.
            if [ -z "''${CARGO_TARGET_DIR:-}" ] && common="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)"; then
              CARGO_TARGET_DIR="$common/cargo-target"
              export CARGO_TARGET_DIR
            fi
          '';
        };
      }
    );
}
