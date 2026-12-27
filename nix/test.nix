# The module's services in a VM, with a stand-in for Pangolin: its database in a directory only root
# can enter, in WAL mode and held open by a root process
{ testers, writeText, python3, coreutils, util-linux, module }:
let
  dbDir = "/var/lib/pangolin/db";
  fixtures = ../integrations/pangolin/tests/fixtures;

  # A denied request carrying credentials in its query, headers and URL
  secretRow = writeText "secret-row.sql" ''
    INSERT INTO requestAuditLog (timestamp, orgId, action, reason, resourceId, ip, path, query, headers,
        originalRequestURL)
    VALUES (strftime('%s', 'now'), 'org-1', 0, 201, 7, '192.0.2.44', '/wp-login.php', 'token=s3cr3t-query',
        '{"cookie":"s3cr3t-cookie"}', 'https://cloud.example.com/wp-login.php?token=s3cr3t-url');
  '';

  fakePangolin = writeText "fake-pangolin.py" ''
    import os, sqlite3, time
    os.makedirs("${dbDir}", mode=0o700, exist_ok=True)
    os.chmod("${dbDir}", 0o700)
    os.umask(0o077)
    db = sqlite3.connect("${dbDir}/db.sqlite", isolation_level=None)
    db.execute("PRAGMA journal_mode = WAL")
    db.executescript(open("${fixtures}/pangolin-schema.sql").read())
    # Act when told to, through the WAL: /run/sql holds SQL to run once, /run/client-online a state
    while True:
        online = os.path.exists("/run/client-online")
        db.execute("UPDATE clients SET online = ? WHERE clientId = 11 AND online != ?", (online, online))
        if os.path.exists("/run/sql"):
            db.executescript(open("/run/sql").read())
            os.remove("/run/sql")
        time.sleep(0.2)
  '';
in
testers.runNixOSTest {
  name = "oversight";

  nodes.machine = { pkgs, lib, ... }: {
    imports = [ module ];
    networking.hostName = "vps-a";
    environment.systemPackages = [ pkgs.jq ];
    users.users.alice = { isNormalUser = true; extraGroups = [ "oversight" ]; };
    users.users.mallory.isNormalUser = true;

    # Readable by root only, like a secret from sops
    system.activationScripts.token = ''
      mkdir -p /run/secrets
      (umask 077; echo dev-token > /run/secrets/token)
    '';
    systemd.services.fake-pangolin.serviceConfig.ExecStart = "${lib.getExe python3} ${fakePangolin}";

    services.oversight = {
      enable = true;
      settings = {
        role = "hub";
        sources = [
          { type = "pangolinLogs"; id = "pangolin"; dbPath = "${dbDir}/db.sqlite"; intervalSecs = 1; }
          { type = "pangolinStatus"; id = "status"; dbPath = "${dbDir}/db.sqlite"; intervalSecs = 1; }
          { type = "pangolinClients"; id = "clients"; dbPath = "${dbDir}/db.sqlite"; intervalSecs = 1; }
          { type = "pangolinSessions"; id = "sessions"; dbPath = "${dbDir}/db.sqlite"; intervalSecs = 1; }
        ];
      };
    };
  };

  testScript = ''
    import json

    def run_sql(path):
        machine.succeed(f"cp {path} /run/sql.new && mv /run/sql.new /run/sql")
        machine.wait_until_succeeds("! test -e /run/sql")

    def events(args=""):
        out = machine.succeed(f"runuser -u alice -- oversight events --json {args}")
        return [json.loads(line) for line in out.splitlines()]

    def sources():
        checks = json.loads(machine.succeed("runuser -u alice -- oversight checks --json"))[0]["checks"]
        return {c["id"]: (c["status"], c["detail"]) for c in checks if c["id"].startswith("source.")}

    machine.wait_for_unit("oversight.service")
    with subtest("started means ready for clients"):
        assert machine.succeed("systemctl show -P Type oversight.service").strip() == "notify"
        machine.succeed("runuser -u alice -- oversight status")
        machine.succeed("systemctl restart oversight.service && runuser -u alice -- oversight events")

    with subtest("waits for Pangolin's database"):
        machine.fail("test -e ${dbDir}")
        # Long enough for the helper to exit and be started again several times
        machine.sleep(35)
        machine.succeed("systemctl is-active oversight.service oversight-pangolin-db.socket")
        assert machine.succeed("systemctl show -P NRestarts oversight.service").strip() == "0"
        assert events() == [], events()
        # Not a failure yet
        assert set(sources().values()) == {("ok", "running")}, sources()

    with subtest("logs, status, online clients and sign-ins come through the helper"):
        machine.succeed("systemctl start fake-pangolin.service")
        machine.wait_for_file("${dbDir}/db.sqlite-shm")
        # Every table first, or rows written before its first read count as history. The first lookup
        # after the database appears can reach a helper started before it and fail, delaying a table.
        for log_type in ["access", "action", "connection", "request"]:
            machine.wait_until_succeeds(f"journalctl -u oversight | grep 'starting {log_type} logs'")
        machine.wait_until_succeeds("journalctl -u oversight | grep 'starting at status row'")
        machine.wait_until_succeeds("journalctl -u oversight | grep 'starting at the newest session'")
        run_sql("${fixtures}/pangolin-rows.sql")
        # Rows are committed one by one, so a table read just before its rows waits for the next poll
        machine.wait_until_succeeds("runuser -u alice -- oversight events --json --source pangolin | jq -s -e 'length == 5'")
        assert events("--action request.denied")[0]["target"]["name"] == "Cloud", events()
        machine.wait_until_succeeds("runuser -u alice -- oversight events --json --source sessions --action login | grep -q alice")
        machine.succeed("echo \"INSERT INTO statusHistory (entityType, entityId, orgId, status, timestamp) "
          "VALUES ('site', 42, 'org-1', 'offline', strftime('%s', 'now'));\" > /tmp/offline.sql")
        run_sql("/tmp/offline.sql")
        machine.wait_until_succeeds("runuser -u alice -- oversight events --json --action site.offline | grep -q homelab")
        machine.succeed("runuser -u alice -- oversight checks --json | jq -e "
          "'.[0].checks[] | select(.id == \"site.42\") | .status == \"crit\"' >&2")
        machine.succeed("touch /run/client-online")
        machine.wait_until_succeeds("runuser -u alice -- oversight events --json --action client.connect | grep alice-laptop")
        run_sql("${secretRow}")
        machine.wait_until_succeeds("runuser -u alice -- oversight events --json --action request.denied | jq -s -e 'length == 2'")

    with subtest("credentials are never stored"):
        dump = machine.succeed("runuser -u alice -- oversight events --json; "
          "for id in $(runuser -u alice -- oversight events --json --action request.denied | jq -r .id); do "
          "runuser -u alice -- oversight show --json $id; done")
        assert "[redacted]" in dump and "s3cr3t" not in dump, dump
        machine.fail("grep -rqa s3cr3t /var/lib/oversight")

    with subtest("session IDs never leave Pangolin's database"):
        assert "fake-session-" in machine.succeed("${python3.interpreter} -c 'import sqlite3; "
          "print(sqlite3.connect(\"file:${dbDir}/db.sqlite?mode=ro\", uri=True).execute(\"SELECT id FROM session\").fetchall())'")
        dump = machine.succeed("runuser -u alice -- oversight events --json --source sessions")
        assert "fake-session-" not in dump and "expiresAt" not in dump, dump
        machine.fail("grep -rqa fake-session- /var/lib/oversight")

    agent = machine.succeed("systemctl show -P MainPID oversight.service").strip()
    helper = machine.succeed("systemctl show -P MainPID oversight-pangolin-db.service").strip()
    assert helper != "0", "the helper is running"

    # Run something as if it were the service: its user, its view of the file system, its capabilities
    def inside(pid, command, caps=""):
        uid = machine.succeed(f"stat -c %u /proc/{pid}").strip()
        ambient = f"--inh-caps={caps} --ambient-caps={caps}" if caps else ""
        bounding = f"--bounding-set=-all,{caps}" if caps else "--bounding-set=-all"
        return (f"nsenter -t {pid} -m -n -r -- ${util-linux}/bin/setpriv --reuid={uid} --clear-groups {ambient} "
          f"{bounding} ${coreutils}/bin/{command}")

    def status(pid, field):
        return machine.succeed(f"grep '^{field}:' /proc/{pid}/status").split()[1:]

    with subtest("the agent is an unprivileged user"):
        assert machine.succeed(f"ps -o user= -p {agent}").strip() == "oversight"
        for field in ["CapEff", "CapPrm", "CapBnd", "CapAmb"]:
            assert int(status(agent, field)[0], 16) == 0, field
        assert status(agent, "NoNewPrivs") == ["1"]
        # The same command works where it should, so its failures below mean something
        machine.succeed(inside(agent, "cat /etc/passwd"))
        machine.succeed(inside(agent, "touch /var/lib/oversight/probe && rm /var/lib/oversight/probe"))
        for path in ["${dbDir}/db.sqlite", "/run/secrets/token", "/etc/shadow"]:
            machine.succeed(f"test -e {path}")
            machine.fail(inside(agent, f"cat {path}"))
        machine.fail(inside(agent, "touch /etc/x"))
        machine.fail(inside(agent, "touch ${dbDir}/x"))

    with subtest("the helper can read the database and nothing else"):
        cap = 1 << 2  # CAP_DAC_READ_SEARCH
        for field in ["CapEff", "CapPrm", "CapBnd", "CapAmb"]:
            assert int(status(helper, field)[0], 16) == cap, field
        assert status(helper, "Uid")[0] != "0"
        caps = "+dac_read_search"
        machine.succeed(inside(helper, "stat ${dbDir}/db.sqlite", caps))
        assert "SQLite format" in machine.succeed(inside(helper, "head -c 15 ${dbDir}/db.sqlite", caps))
        for path in ["/etc/shadow", "/run/secrets/token", "/var/lib/oversight/events.db", "/run/oversight/oversight.sock"]:
            machine.succeed(f"test -e {path}")
            machine.fail(inside(helper, f"stat {path}", caps))
        machine.fail(inside(helper, "touch ${dbDir}/x", caps))
        machine.fail(inside(helper, "truncate -s 0 ${dbDir}/db.sqlite", caps))
        root = set(machine.succeed(f"ls -A /proc/{helper}/root").split())
        assert root == {"dev", "etc", "nix", "proc", "run", "sys", "tmp", "var"}, root
        files = machine.succeed(f"cd /proc/{helper}/root && find etc run tmp var -type f").split()
        # systemd adds the OS name and version
        files = [f for f in files if not f.startswith("${dbDir}/"[1:]) and not f.endswith("/os-release")]
        assert files == [], files
        links = machine.succeed(f"nsenter -t {helper} -n ip -o link").splitlines()
        assert len(links) == 1 and " lo:" in links[0], links
        machine.fail("test -e ${dbDir}/x")

    with subtest("files and sockets are private"):
        assert machine.succeed("stat -c '%a %U' /var/lib/oversight").split() == ["700", "oversight"]
        for f in ["events.db", "events.db-wal", "events.db-shm", "identity.key"]:
            assert machine.succeed(f"stat -c '%a %U' /var/lib/oversight/{f}").split() == ["600", "oversight"], f
        assert machine.succeed("stat -c '%a %U' /run/oversight-pangolin-db/socket").split() == ["600", "oversight"]
        assert machine.succeed("stat -c '%a %G' /run/oversight/oversight.sock").split() == ["660", "oversight"]
        machine.fail("runuser -u mallory -- oversight status")
        # Members of the group may query the agent but not the database helper
        machine.fail("runuser -u alice -- ${python3.interpreter} -c "
          "'import socket; socket.socket(socket.AF_UNIX).connect(\"/run/oversight-pangolin-db/socket\")'")

    with subtest("the agent has a post-quantum identity key"):
        pin = machine.succeed("runuser -u alice -- oversight identity").strip()
        assert pin.startswith("mldsa87:"), pin
        assert machine.succeed("oversight identity --key /var/lib/oversight/identity.key").strip() == pin
        machine.fail("runuser -u alice -- oversight identity --key /var/lib/oversight/identity.key")

    with subtest("checks"):
        machine.succeed("runuser -u alice -- oversight checks --json | jq -e "
          "'[.[0].checks[] | select(.id == \"source.pangolin\" or .id == \"source.status\" or .id == \"source.clients\" "
          "or .id == \"source.sessions\" or .id == \"store.size\" or .id == \"disk.data\") | .status] | length == 6 and (map(. == \"ok\") | all)' >&2")

    with subtest("failing reads show in the checks and as warnings in the journal"):
        machine.succeed("systemctl stop oversight-pangolin-db.socket oversight-pangolin-db.service")
        for id in ["pangolin", "status", "clients", "sessions"]:
            machine.wait_until_succeeds("runuser -u alice -- oversight checks --json | jq -e "
              f"'.[0].checks[] | select(.id == \"source.{id}\") | .status == \"warn\" and (.detail | contains(\"failed\"))' >&2")
            machine.succeed(f"journalctl -u oversight -p warning -o cat | grep 'reading .* failed.*source={id}' >&2")
        machine.succeed("systemctl start oversight-pangolin-db.socket")
        for id in ["pangolin", "status", "clients", "sessions"]:
            machine.wait_until_succeeds("runuser -u alice -- oversight checks --json | jq -e "
              f"'.[0].checks[] | select(.id == \"source.{id}\") | .status == \"ok\"' >&2")
        journal = machine.succeed("journalctl -u oversight -u oversight-pangolin-db -a -o cat")
        assert " INFO " in journal and "\x1b" not in journal and "<6>" not in journal, journal
        machine.fail("journalctl -u oversight -p warning -o cat | grep ' INFO '")

    with subtest("Pangolin restarts"):
        machine.succeed("systemctl stop fake-pangolin.service; rm /run/client-online")
        machine.sleep(3)
        machine.succeed("systemctl start fake-pangolin.service")
        machine.wait_until_succeeds("runuser -u alice -- oversight events --json --action client.disconnect | grep alice-laptop")

    with subtest("state from a version that ran as root is taken over"):
        before = len(events())
        machine.succeed("systemctl stop oversight.service")
        # Versions that ran as root predate identity keys
        machine.succeed("rm /var/lib/oversight/identity.key")
        machine.succeed("chown -R root:root /var/lib/oversight; chmod 755 /var/lib/oversight; chmod 644 /var/lib/oversight/*")
        machine.succeed("systemctl start oversight.service && runuser -u alice -- oversight status")
        assert len(events()) == before
        run_sql("${secretRow}")
        machine.wait_until_succeeds(f"runuser -u alice -- oversight events --json | jq -s -e 'length == {before + 1}'")
        assert machine.succeed("stat -c '%a %U' /var/lib/oversight/events.db").split() == ["600", "oversight"]
        assert machine.succeed("stat -c '%a %U' /var/lib/oversight/identity.key").split() == ["600", "oversight"]

    print(machine.succeed("systemd-analyze security --no-pager oversight.service oversight-pangolin-db.service | cat"))
  '';
}
