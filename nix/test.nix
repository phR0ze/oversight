# The module's services in a VM, with a stand-in for Pangolin: its database in a directory only root
# can enter, in WAL mode and held open by a root process
{ testers, writeText, python3, coreutils, util-linux, module }:
let
  dbDir = "/var/lib/pangolin/db";
  webhook = "http://127.0.0.1:9872/";

  fakePangolin = writeText "fake-pangolin.py" ''
    import os, sqlite3, time
    os.makedirs("${dbDir}", mode=0o700, exist_ok=True)
    os.chmod("${dbDir}", 0o700)
    os.umask(0o077)
    db = sqlite3.connect("${dbDir}/db.sqlite", isolation_level=None)
    db.executescript("""
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS resources (resourceId INTEGER PRIMARY KEY, name TEXT, fullDomain TEXT);
      CREATE TABLE IF NOT EXISTS siteResources (siteResourceId INTEGER PRIMARY KEY, name TEXT);
      CREATE TABLE IF NOT EXISTS "user" (userId TEXT PRIMARY KEY, username TEXT, passwordHash TEXT);
      CREATE TABLE IF NOT EXISTS clients (clientId INTEGER PRIMARY KEY, name TEXT, userId TEXT, online INTEGER);
      INSERT OR IGNORE INTO resources VALUES (7, 'Cloud', 'cloud.example.com');
      INSERT OR IGNORE INTO "user" VALUES ('u1', 'alice', 'hash');
      INSERT OR IGNORE INTO clients VALUES (11, 'alice-laptop', 'u1', 0);
    """)
    # Come online when told to, through the WAL
    while True:
        online = os.path.exists("/run/client-online")
        db.execute("UPDATE clients SET online = ? WHERE clientId = 11 AND online != ?", (online, online))
        time.sleep(0.2)
  '';

  row = id: ''{"event": "request", "data": {"id": ${toString id}, "orgId": "org-1", "action": 0, "resourceId": 7,
    "ip": "192.0.2.44", "path": "/wp-login.php", "query": "token=s3cr3t-query",
    "originalRequestURL": "https://cloud.example.com/wp-login.php?token=s3cr3t-url",
    "headers": "{\"cookie\":\"s3cr3t-cookie\"}"}}'';
  batch = id: writeText "batch.json" "[${row id}]";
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
          { type = "pangolinWebhook"; id = "pangolin"; listen = "127.0.0.1:9872";
            tokenFile = "/run/secrets/token"; dbPath = "${dbDir}/db.sqlite"; }
          { type = "pangolinClients"; id = "clients"; dbPath = "${dbDir}/db.sqlite"; intervalSecs = 1; }
        ];
      };
    };
  };

  testScript = ''
    import json

    def send(batch):
        machine.succeed(f"curl -sSf -H 'Authorization: Bearer dev-token' --data-binary @{batch} ${webhook}")

    def events(args=""):
        out = machine.succeed(f"runuser -u alice -- oversight events --json {args}")
        return [json.loads(line) for line in out.splitlines()]

    machine.wait_for_unit("oversight.service")
    machine.wait_for_open_port(9872)

    with subtest("works before Pangolin's database exists"):
        machine.fail("test -e ${dbDir}")
        send("${batch 1}")
        # Long enough for the helper to exit and be started again several times
        machine.sleep(35)
        assert events()[0]["target"] == {"type": "resource", "id": "7"}, events()
        machine.succeed("systemctl is-active oversight.service oversight-pangolin-db.socket")

    with subtest("names and online clients come through the helper"):
        machine.succeed("systemctl start fake-pangolin.service")
        machine.wait_for_file("${dbDir}/db.sqlite-shm")
        machine.wait_until_succeeds("journalctl -u oversight | grep 'starting point'")
        send("${batch 2}")
        assert machine.succeed("systemctl show -P NRestarts oversight.service").strip() == "0"
        assert events("-n 1")[0]["target"]["name"] == "Cloud", events("-n 1")
        machine.succeed("touch /run/client-online")
        machine.wait_until_succeeds("runuser -u alice -- oversight events --json --action client.connect | grep alice-laptop")

    with subtest("credentials are never stored"):
        dump = machine.succeed("runuser -u alice -- oversight events --json; "
          "for id in $(runuser -u alice -- oversight events --json --action request.denied | jq -r .id); do "
          "runuser -u alice -- oversight show --json $id; done")
        assert "[redacted]" in dump and "s3cr3t" not in dump, dump
        machine.fail("grep -rqa s3cr3t /var/lib/oversight")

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
        for f in ["events.db", "events.db-wal", "events.db-shm"]:
            assert machine.succeed(f"stat -c '%a %U' /var/lib/oversight/{f}").split() == ["600", "oversight"], f
        assert machine.succeed("stat -c '%a %U' /run/oversight-pangolin-db/socket").split() == ["600", "oversight"]
        assert machine.succeed("stat -c '%a %G' /run/oversight/oversight.sock").split() == ["660", "oversight"]
        machine.fail("runuser -u mallory -- oversight status")
        # Members of the group may query the agent but not the database helper
        machine.fail("runuser -u alice -- ${python3.interpreter} -c "
          "'import socket; socket.socket(socket.AF_UNIX).connect(\"/run/oversight-pangolin-db/socket\")'")

    with subtest("checks"):
        machine.succeed("runuser -u alice -- oversight checks --json | jq -e "
          "'[.[0].checks[] | select(.id == \"source.pangolin\" or .id == \"source.clients\" or .id == \"store.size\" "
          "or .id == \"disk.data\") | .status] | length == 4 and (map(. == \"ok\") | all)' >&2")

    with subtest("Pangolin restarts"):
        machine.succeed("systemctl stop fake-pangolin.service; rm /run/client-online")
        machine.sleep(3)
        machine.succeed("systemctl start fake-pangolin.service")
        machine.wait_until_succeeds("runuser -u alice -- oversight events --json --action client.disconnect | grep alice-laptop")

    with subtest("state from a version that ran as root is taken over"):
        before = len(events())
        machine.succeed("systemctl stop oversight.service")
        machine.succeed("chown -R root:root /var/lib/oversight; chmod 755 /var/lib/oversight; chmod 644 /var/lib/oversight/*")
        machine.succeed("systemctl start oversight.service")
        machine.wait_for_open_port(9872)
        machine.wait_until_succeeds("runuser -u alice -- oversight status")
        assert len(events()) == before
        send("${batch 3}")
        assert len(events()) == before + 1
        assert machine.succeed("stat -c '%a %U' /var/lib/oversight/events.db").split() == ["600", "oversight"]

    print(machine.succeed("systemd-analyze security --no-pager oversight.service oversight-pangolin-db.service | cat"))
  '';
}
