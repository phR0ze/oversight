# Pangolin's part of the oversight NixOS module, imported by nix/module.nix
#
# ### Description
# Sources keep naming Pangolin's database with `dbPath`, but the agent has no access to it. A second
# service, `oversight-pangolin-db` (`oversight helper pangolin-db`), reads it and answers just the
# agent's fixed questions (names, online clients, log settings, new log and status rows, recent
# sign-ins without their session IDs) over a socket only the agent may use. It may read any file but
# sees only that database's directory, read-only, and has no network. The agent's config gets the socket in place of each `dbPath`.
#
# A `pangolinWebhook` source (superseded by `pangolinLogs`) must listen on a port from 1024 up, as
# the agent may not bind lower ones; opening it to the sender is left to the host's firewall.
#---------------------------------------------------------------------------------------------------
{ config, lib, pkgs, ... }:
let
  cfg = config.services.oversight;

  dbSocket = "/run/oversight-pangolin-db/socket";
  dbPaths = lib.unique (lib.catAttrs "dbPath" cfg.settings.sources);
  dbPath = lib.head dbPaths;

  # Nothing but the mount points the database helper needs
  emptyRoot = pkgs.runCommand "oversight-pangolin-db-root" { } ''
    mkdir -p "$out"/{dev,etc,nix/store,proc,run,sys,tmp,var/tmp} "$out"${lib.escapeShellArg (dirOf dbPath)}
  '';
in
{
  config = lib.mkIf (cfg.enable && dbPaths != [ ]) {
    assertions = [
      { assertion = lib.length dbPaths <= 1;
        message = "services.oversight.settings.sources: every dbPath must name the same Pangolin database"; }
    ];

    # What the agent gets instead of the path it can't read
    services.oversight.sourceRewrites = [
      (s: if s ? dbPath then removeAttrs s [ "dbPath" ] // { inherit dbSocket; } else s)
    ];

    # Pangolin's database may be readable by everyone
    systemd.services.oversight.serviceConfig.InaccessiblePaths = map (db: "-${dirOf db}") dbPaths;

    systemd.sockets.oversight-pangolin-db = {
      description = "Pangolin database lookups for oversight";
      wantedBy = [ "sockets.target" ];
      listenStreams = [ dbSocket ];
      socketConfig = {
        SocketUser = "oversight";
        SocketMode = "0600";
        DirectoryMode = "0755";
        # A helper that can't start is retried slowly, instead of the socket failing for good
        PollLimitIntervalSec = "10s";
        PollLimitBurst = 2;
      };
    };

    # Started by the socket. While the database doesn't exist it exits now and then, and the next
    # lookup starts it again with a fresh view of the directory.
    systemd.services.oversight-pangolin-db = {
      description = "Pangolin database lookups for oversight";
      requires = [ "oversight-pangolin-db.socket" ];
      after = [ "oversight-pangolin-db.socket" ];
      startLimitIntervalSec = 0;
      serviceConfig = cfg.sandbox // {
        ExecStart = "${cfg.package}/bin/oversight helper pangolin-db --db ${lib.escapeShellArg dbPath}";
        StandardInput = "socket";
        StandardOutput = "journal";
        StandardError = "journal";
        DynamicUser = true;

        # Reads the database whoever owns it, but sees nothing else: an empty root with only the
        # Nix store and the database's directory, read-only (checked by nix/test.nix)
        AmbientCapabilities = [ "CAP_DAC_READ_SEARCH" ];
        CapabilityBoundingSet = [ "CAP_DAC_READ_SEARCH" ];
        # SQLite asks access(2), which otherwise ignores capabilities of users other than root
        SecureBits = "no-setuid-fixup no-setuid-fixup-locked";
        RootDirectory = emptyRoot;
        MountAPIVFS = true;
        BindLogSockets = false;
        BindReadOnlyPaths = [ builtins.storeDir "-${dirOf dbPath}" ];
        PrivateNetwork = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
      };
    };
  };
}
