# The `oversight` binary (agent and CLI)
{ lib, rustPlatform, src }:
let
  cargo = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "oversight";
  version = cargo.workspace.package.version;
  inherit src;
  cargoLock.lockFile = ../Cargo.lock;

  cargoBuildFlags = [ "-p" "oversight-cli" ];
  cargoTestFlags = [ "--workspace" ];

  meta = {
    description = "Health and security monitoring for a small fleet of self-hosted Linux machines";
    license = lib.licenses.mit;
    mainProgram = "oversight";
    platforms = lib.platforms.linux;
  };
}
