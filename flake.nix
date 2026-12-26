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
            meta = with pkgs.lib; {
              description = "Approval-gated command proxy daemon";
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
            ];
            config = {
              Entrypoint = [ "/bin/proxyd-cmd" ];
              ExposedPorts = {
                "8471/tcp" = { };
              };
              User = "65534:65534";
            };
          };
        };

        devShells.default = pkgs.mkShell {
          buildInputs = rustTools;

          shellHook = ''
            echo "proxyd Dev Environment loaded."
            echo "Rust version: $(rustc --version)"
          '';
        };
      }
    );
}
