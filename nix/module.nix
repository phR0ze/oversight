# NixOS module for the oversight agent
#
# ### Description
# Runs `oversight agent` as a system service. `settings` is the agent's JSON config as Nix (see
# `oversight config schema` or crates/core/src/config.rs); the generated file is checked with
# `oversight config validate` at build time, so a mistake fails the build instead of the service.
#
# The service runs as root to read its secrets (e.g. a webhook token from sops) and other
# applications' databases, but is otherwise confined: a read-only system, no capabilities beyond
# CAP_DAC_OVERRIDE, and write access only to its own state and `readWritePaths`.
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
#       { type = "pangolinWebhook"; id = "pangolin"; listen = "192.168.10.1:9872";
#         tokenFile = config.sops.secrets."oversight/pangolinToken".path;
#         dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
#       { type = "pangolinClients"; id = "pangolin-clients";
#         dbPath = "/var/lib/pangolin/config/db/db.sqlite"; }
#     ];
#   };
#   # Pangolin's database is in WAL mode: even a read-only reader needs its directory writable
#   readWritePaths = [ "/var/lib/pangolin/config/db" ];
# };
# ```
# Opening the webhook's port to the sender (e.g. only from the Pangolin container) is left to the
# host's firewall configuration.
#---------------------------------------------------------------------------------------------------
{ self }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.oversight;
  json = pkgs.formats.json { };

  # The settings written out and validated by the agent itself
  configFile = pkgs.runCommand "oversight-config.json" {
    nativeBuildInputs = [ cfg.package ];
    config = builtins.toJSON cfg.settings;
    passAsFile = [ "config" ];
  } ''
    cp "$configPath" "$out"
    oversight config validate "$out"
  '';
in
{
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

    readWritePaths = lib.mkOption {
      description = ''
        Extra paths the agent may write to, besides its own state. Needed for another
        application's SQLite database in WAL mode, whose directory must be writable even to read it.
      '';
      type = lib.types.listOf lib.types.str;
      default = [ ];
    };

    configFile = lib.mkOption {
      description = "The generated, validated config file";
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

    # The CLI's default socket path matches, so `oversight events` needs no flags on the host
    systemd.services.oversight = {
      description = "oversight agent";
      wantedBy = [ "multi-user.target" ];
      # Not in the boot path's way: webhooks bind with IP_FREEBIND, so the agent needs no network
      # to start, and sources retry on their own
      serviceConfig = {
        ExecStart = "${cfg.package}/bin/oversight agent --config ${configFile}";
        Restart = "always";
        RestartSec = "5s";
        Group = cfg.group;
        StateDirectory = "oversight";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "oversight";
        RuntimeDirectoryMode = "0750";

        ProtectSystem = "strict";
        ReadWritePaths = cfg.readWritePaths;
        CapabilityBoundingSet = [ "CAP_DAC_OVERRIDE" ];
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectClock = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" "AF_NETLINK" ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
      };
    };
  };
}
