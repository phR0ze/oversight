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
  in
  {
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
      ];

      # Set the rust source path for rust-analyzer to be happy
      RUST_SRC_PATH = "${pkgs.rust.packages.stable.rustPlatform.rustLibSrc}";

      shellHook = ''
        export PATH="$HOME/.cargo/bin:$PATH"
        echo -e "oversight dev shell:\n - $(rustc --version)"
      '';
    };
  });
}
