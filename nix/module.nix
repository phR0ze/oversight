# NixOS module for the oversight agent
#
# ### Description
# Runs `oversight agent` as a system service. `settings` is the agent's JSON config as Nix (see
# `oversight config schema` or crates/core/src/config.rs); the generated file is checked with
# `oversight config validate` at build time, so a mistake fails the build instead of the service.
#
# The agent runs as its own user without any capabilities, in a read-only system, and can write
# only to its own state. What else it needs is handed to it:
# - Pangolin's database: sources keep naming it with `dbPath`, but the agent has no access to it. A
#   second service, `oversight-pangolin-db`, reads it and answers just the agent's fixed questions
#   (names, online clients, new log and status rows) over a socket only the agent may use. It may
#   read any file but sees only that database's directory, read-only, and has no network.
# - Secrets: a webhook source's `tokenFile` is read by systemd and passed on as a credential, so it
#   can stay readable by root only.
#
# Members of `group` can query the agent through its socket, e.g. `oversight events`.
#
# ### Example
# ```nix
# services.oversight = {
#   enable = true;
#   settings = {
#     role = "hub";
#     sources = [
#       { type = "pangolinLogs"; id = "pangolin";
#         dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
#       { type = "pangolinStatus"; id = "pangolin-status";
#         dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
#       { type = "pangolinClients"; id = "pangolin-clients";
#         dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
#     ];
#   };
# };
# ```
# A `pangolinWebhook` source (superseded by `pangolinLogs`) must listen on a port from 1024 up, as
# the agent may not bind lower ones; opening it to the sender is left to the host's firewall.
#---------------------------------------------------------------------------------------------------
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.oversight;
  json = pkgs.formats.json { };

  dbSocket = "/run/oversight-pangolin-db/socket";
  credentialDir = "/run/credentials/oversight.service";

  sources = cfg.settings.sources;
  dbPaths = lib.unique (lib.catAttrs "dbPath" sources);
  dbPath = lib.head dbPaths;
  withToken = lib.filter (s: s ? tokenFile) sources;

  # What the agent gets instead of paths it can't read
  confined = cfg.settings // {
    sources = map (s:
      removeAttrs s [ "dbPath" ]
      // lib.optionalAttrs (s ? dbPath) { inherit dbSocket; }
      // lib.optionalAttrs (s ? tokenFile) { tokenFile = "${credentialDir}/${s.id}.token"; }
    ) sources;
  };

  # The settings written out and validated by the agent itself, both as given, so a mistake in a
  # path is reported, and as the agent gets them
  configFile = pkgs.runCommand "oversight-config.json" {
    nativeBuildInputs = [ cfg.package ];
    given = builtins.toJSON cfg.settings;
    config = builtins.toJSON confined;
    passAsFile = [ "given" "config" ];
  } ''
    oversight config validate "$givenPath"
    cp "$configPath" "$out"
    oversight config validate "$out"
  '';

  # Nothing but the mount points the database helper needs
  emptyRoot = pkgs.runCommand "oversight-pangolin-db-root" { } ''
    mkdir -p "$out"/{dev,etc,nix/store,proc,run,sys,tmp,var/tmp} "$out"${lib.escapeShellArg (dirOf dbPath)}
  '';

  # Confinement shared by both services
  sandbox = {
    UMask = "0077";
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    ProtectProc = "invisible";
    ProcSubset = "pid";
    ProtectHostname = true;
    ProtectClock = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    ProtectControlGroups = true;
    PrivateTmp = true;
    PrivateDevices = true;
    PrivateIPC = true;
    RemoveIPC = true;
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    KeyringMode = "private";
    SystemCallArchitectures = "native";
    SystemCallFilter = [ "@system-service" "~@privileged @resources" ];
    SystemCallErrorNumber = "EPERM";
  };
in
{
  imports = [
    (lib.mkRemovedOptionModule [ "services" "oversight" "readWritePaths" ]
      "The agent no longer needs write access to Pangolin's database; remove it.")
  ];

  options.services.oversight = {
    enable = lib.mkEnableOption "the oversight agent";

    package = lib.mkOption {
      description = "The oversight package";
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "oversight.packages.\${system}.default";
    };

    settings = lib.mkOption {
      description = ''
        The agent's config (JSON, camelCase keys). Unknown keys fail the build. `version`, `host`,
        `dataDir` and `socket` have defaults; `role` and `sources` are up to the host.
      '';
      type = lib.types.submodule {
        freeformType = json.type;
        options = {
          version = lib.mkOption {
            description = "Config format version";
            type = lib.types.int;
            default = 1;
          };
          host = lib.mkOption {
            description = "This host's name in events and clients";
            type = lib.types.str;
            default = config.networking.hostName;
            defaultText = lib.literalExpression "config.networking.hostName";
          };
          sources = lib.mkOption {
            description = "Event sources, see the example at the top of this file";
            type = lib.types.listOf json.type;
            default = [ ];
          };
          role = lib.mkOption {
            description = "`hub` for publicly reachable hosts, `edge` for hosts behind NAT";
            type = lib.types.enum [ "hub" "edge" ];
          };
          dataDir = lib.mkOption {
            description = "Where the agent keeps its database and checkpoints";
            type = lib.types.str;
            default = "/var/lib/oversight";
          };
          socket = lib.mkOption {
            description = "Unix socket the local CLI connects to";
            type = lib.types.str;
            default = "/run/oversight/oversight.sock";
          };
        };
      };
      default = { };
    };

    group = lib.mkOption {
      description = "Group whose members may query the agent through its socket";
      type = lib.types.str;
      default = "oversight";
    };

    configFile = lib.mkOption {
      description = "The generated, validated config file the agent runs with";
      type = lib.types.path;
      readOnly = true;
      default = configFile;
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      { assertion = cfg.settings.dataDir == "/var/lib/oversight";
        message = "services.oversight.settings.dataDir: the module manages /var/lib/oversight as the service's StateDirectory; use the default"; }
      { assertion = cfg.settings.socket == "/run/oversight/oversight.sock";
        message = "services.oversight.settings.socket: the module manages /run/oversight as the service's RuntimeDirectory; use the default"; }
      { assertion = lib.length dbPaths <= 1;
        message = "services.oversight.settings.sources: every dbPath must name the same Pangolin database"; }
    ];

    environment.systemPackages = [ cfg.package ];
    users.groups.${cfg.group} = { };
    users.users.oversight = {
      description = "oversight agent";
      isSystemUser = true;
      group = cfg.group;
    };

    # The CLI's default socket path matches, so `oversight events` needs no flags on the host
    systemd.services.oversight = {
      description = "oversight agent";
      wantedBy = [ "multi-user.target" ];
      # Not in the boot path's way: sources retry on their own, and webhooks bind with IP_FREEBIND,
      # so the agent needs no network to start
      serviceConfig = sandbox // {
        ExecStart = "${cfg.package}/bin/oversight agent --config ${configFile}";
        Restart = "always";
        RestartSec = "5s";
        User = "oversight";
        Group = cfg.group;
        LoadCredential = map (s: "${s.id}.token:${s.tokenFile}") withToken;
        # A state directory left by a version that ran as root is handed over to the user
        StateDirectory = "oversight";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "oversight";
        RuntimeDirectoryMode = "0750";

        CapabilityBoundingSet = "";
        PrivateUsers = true;
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        # Pangolin's database may be readable by everyone
        InaccessiblePaths = map (db: "-${dirOf db}") dbPaths;
      };
    };

    systemd.sockets.oversight-pangolin-db = lib.mkIf (dbPaths != [ ]) {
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
    systemd.services.oversight-pangolin-db = lib.mkIf (dbPaths != [ ]) {
      description = "Pangolin database lookups for oversight";
      requires = [ "oversight-pangolin-db.socket" ];
      after = [ "oversight-pangolin-db.socket" ];
      startLimitIntervalSec = 0;
      serviceConfig = sandbox // {
        ExecStart = "${cfg.package}/bin/oversight pangolin-db --db ${lib.escapeShellArg dbPath}";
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
