# NixOS module for the oversight agent
#
# ### Description
# Runs `oversight agent` as a system service. `settings` is the agent's JSON config as Nix (see
# `oversight config schema`); the generated file is checked with `oversight config validate` at
# build time, so a mistake fails the build instead of the service.
#
# The agent runs as its own user without any capabilities, in a read-only system, and can write
# only to its own state. What else it needs is handed to it:
# - By each integration's own module (`integrations/<name>/nix/module.nix`, imported below), e.g.
#   Pangolin's database through a confined helper. Integrations may rewrite source entries before
#   the agent sees them (`sourceRewrites`) and reuse the agent's confinement (`sandbox`).
# - Secrets: a source's `tokenFile` is read by systemd and passed on as a credential, so it can
#   stay readable by root only.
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
#       { type = "pangolinSessions"; id = "pangolin-sessions";
#         dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
#     ];
#   };
# };
# ```
#---------------------------------------------------------------------------------------------------
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.oversight;
  json = pkgs.formats.json { };

  credentialDir = "/run/credentials/oversight.service";

  sources = cfg.settings.sources;
  withToken = lib.filter (s: s ? tokenFile) sources;

  # What the agent gets instead of paths it can't read: the integrations' rewrites, then secrets
  # as credentials
  credential = s: s // lib.optionalAttrs (s ? tokenFile) { tokenFile = "${credentialDir}/${s.id}.token"; };
  confined = cfg.settings // {
    sources = map (s: credential (lib.pipe s cfg.sourceRewrites)) sources;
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

  # Confinement shared by the agent and the integrations' helpers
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
    ../integrations/pangolin/nix/module.nix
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

    sourceRewrites = lib.mkOption {
      description = "Set by integrations: functions applied to each source entry before the agent gets it";
      type = lib.types.listOf (lib.types.functionTo json.type);
      default = [ ];
      internal = true;
    };

    sandbox = lib.mkOption {
      description = "The agent's systemd confinement, for integrations' helper services to start from";
      type = lib.types.attrs;
      default = sandbox;
      readOnly = true;
      internal = true;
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
      };
    };
  };
}
