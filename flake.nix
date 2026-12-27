# oversight dev shell: Rust (agent and CLI)
# - Mirrors apps.dev.rust from the downstream NixOS configuration
# - https://nixos.wiki/wiki/Rust
# - Flutter and the Android SDK are added once the app work starts (see docs/design.md)
#
# nativeBuildInputs vs buildInputs vs packages
# - for mkShells they are all treated the same
# - [longer explanation](https://discourse.nixos.org/t/use-buildinputs-or-nativebuildinputs-for-nix-shell/8464)
{
  inputs = {
    # nixos-unstable from 2026.11.03, the same pin as the sibling firefight project
    nixpkgs.url = "github:nixos/nixpkgs/1d060086d60cb76a40cf37109f979d88a5bd6396";
    flake-utils.url = "github:numtide/flake-utils";
  };
  outputs = { self, nixpkgs, flake-utils, ... }: flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" ] (system: let
    pkgs = import nixpkgs { inherit system; };
    lib = pkgs.lib;

    # Only what the Rust build needs, so docs or Nix edits don't rebuild the package
    src = lib.fileset.toSource {
      root = ./.;
      fileset = lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./crates ./integrations ];
    };
  in
  {
    # `nix build`: the oversight binary, with the workspace tests run as part of the build
    packages.default = pkgs.callPackage ./nix/package.nix { inherit src; };

    # `nix flake check`: the package builds and the module produces a config the agent accepts
    checks = {
      package = self.packages.${system}.default;
      # The services in a VM: sandboxing, permissions, redaction and an upgrade from 0.3
      vm = pkgs.callPackage ./nix/test.nix { module = self.nixosModules.default; };
      module-config = (nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          self.nixosModules.default
          {
            boot.isContainer = true;
            system.stateVersion = "25.11";
            networking.hostName = "vps-a";
            services.oversight = {
              enable = true;
              settings = {
                role = "hub";
                sources = [
                  { type = "pangolinLogs"; id = "pangolin";
                    dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
                  { type = "pangolinStatus"; id = "pangolin-status";
                    dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
                  { type = "pangolinWebhook"; id = "pangolin-stream"; listen = "192.168.10.1:9872";
                    tokenFile = "/run/secrets/oversight/pangolin-token";
                    dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
                  { type = "pangolinClients"; id = "pangolin-clients";
                    dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
                  { type = "pangolinSessions"; id = "pangolin-sessions";
                    dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
                ];
              };
            };
          }
        ];
      }).config.services.oversight.configFile;
    };

    devShells.default = pkgs.mkShell {

      nativeBuildInputs = with pkgs; [
        bashInteractive                   # Solve for normal shell operation
        just                              # Build recipes in the justfile

        # LLVM tooling
        clang                             # A C language family frontend for LLVM
        lldb                              # Next gen high-performance debugger for Rust
        llvmPackages.bintools             # Use lld instead of ld

        # Rust dependencies
        cargo                             # Rust project dependency management tooling
        rustc                             # Rust compiler
        rust-analyzer                     # Rust LSP
        rustfmt                           # Rust code formatter
        clippy                            # Rust linter

        # Native build requirements
        pkg-config                        # System dependency path resolution

        # Local testing
        sqlite                            # `just run`: the stand-in Pangolin database

        # Security
        cargo-audit                       # `just audit`: known vulnerabilities in dependencies
      ];

      # Set the rust source path for rust-analyzer to be happy
      RUST_SRC_PATH = "${pkgs.rust.packages.stable.rustPlatform.rustLibSrc}";

      shellHook = ''
        export PATH="$HOME/.cargo/bin:$PATH"
        echo -e "oversight dev shell:\n - $(rustc --version)"
      '';
    };
  }) // {
    # `services.oversight`, see nix/module.nix
    nixosModules.default = import ./nix/module.nix { inherit self; };
  };
}
