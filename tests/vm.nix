# Boots the module in VMs.  There is no Wazuh manager in nixpkgs, so the agent
# talks to a stand-in that terminates TLS, records the requests and answers just
# enough for the agent to enroll and go on.  It checks no signatures and answers
# no inventory synchronisation, so this says nothing about a real manager.
{ module }:

{ lib, pkgs, ... }:

let
  tlsFiles = pkgs.runCommand "wazuh-test-certs" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out && cd $out
    openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -subj "/CN=Test CA" \
      -keyout ca.key -out ca.pem
    openssl req -newkey rsa:2048 -nodes -subj "/CN=manager.test" -keyout server.key -out server.csr
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days 36500 -out server.pem \
      -extfile <(echo "subjectAltName=DNS:manager.test")
  '';

  fakeManager = pkgs.writeText "fake-manager.py" ''
    import hashlib, http.server, json, ssl, sys

    # The configuration of the agent's group.  The daemons only start working
    # once the agent has applied it, which it does by "systemctl reload
    # wazuh-agent" on itself.
    CONF = b"<agent_config></agent_config>\n"
    BUNDLE = b"!%d agent.conf\n" % len(CONF) + CONF

    def limits(*names):
        return dict.fromkeys(names, 30000)

    ANSWERS = {
        "/wazuh-manager/enroll": {
            "id": "001",
            "name": "agent",
            "ip": "any",
            "key": "ab" * 32,
            "reenroll_secret": "cd" * 32,
        },
        "/wazuh-manager/control": {
            "agent": {
                "groups": ["default"],
                "config_hash": hashlib.sha256(BUNDLE).hexdigest(),
                "config_token": "default",
            },
            # The modules wait for these, see docs/ref/modules/remoted/https-events-api.md.
            "limits": {
                "fim": limits("file", "registry_key", "registry_value"),
                "sca": limits("checks"),
                "syscollector": limits(
                    "browser_extensions", "groups", "hardware", "hotfixes",
                    "network_address", "network_iface", "network_protocol", "os_info",
                    "packages", "ports", "processes", "services", "users",
                ),
            },
        },
        "/wazuh-manager/download": BUNDLE,
        "/wazuh-manager/stateless": {},
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            print("REQUEST", self.command, self.path, flush=True)
            answer = ANSWERS.get(self.path)
            body = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
            self.send_response(503 if answer is None else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_PUT = answer

    server = http.server.ThreadingHTTPServer(("", 1517), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(sys.argv[1], sys.argv[2])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
  '';

  common = {
    imports = [ module ];
    virtualisation.memorySize = 1536;
    virtualisation.cores = 2;
    networking.hosts."127.0.0.1" = [ "manager.test" ];
    environment.systemPackages = [ pkgs.sqlite ];
    services.wazuh-agent = {
      enable = true;
      managerAddress = "manager.test";
    };
    systemd.services.fake-manager = {
      wantedBy = [ "multi-user.target" ];
      before = [ "wazuh-agentd.service" ];
      serviceConfig.ExecStart = "${lib.getExe pkgs.python3} ${fakeManager} ${tlsFiles}/server.pem ${tlsFiles}/server.key";
    };
  };
in
{
  name = "wazuh-agent";

  nodes = {
    # Password enrollment, configured CA, eBPF whodata.
    agent = {
      imports = [ common ];
      systemd.tmpfiles.rules = [
        "f /run/enrollment-password 0600 root root - hunter2"
        "d /var/lib/watched 0755 root root -"
      ];
      services.wazuh-agent = {
        enrollmentPasswordFile = "/run/enrollment-password";
        tls = {
          verificationMode = "full";
          caFile = "${tlsFiles}/ca.pem";
        };
        extraConfig = ''
          <syscheck>
            <directories whodata="yes">/var/lib/watched</directories>
            <whodata>
              <provider>ebpf</provider>
            </whodata>
          </syscheck>
        '';
      };
    };

    # A token the agent cannot use must not end in an unverified enrollment.
    token = {
      imports = [ common ];
      systemd.tmpfiles.rules = [ "f /run/enrollment-token 0600 root root - not-a-token" ];
      services.wazuh-agent.enrollmentTokenFile = "/run/enrollment-token";
    };

    # Verification asked for, but no CA: the module relies on the agent
    # refusing this instead of falling back to no verification.
    noca = {
      imports = [ common ];
      services.wazuh-agent = {
        autoEnroll = true;
        tls.verificationMode = "full";
      };
    };
  };

  testScript = ''
    home = "/var/lib/wazuh-agent"
    daemons = ["execd", "agentd", "syscheckd", "logcollector", "modulesd"]
    # The client.keys line made from the stand-in's answer.
    key = "001 agent any " + "ab" * 32


    def pid(daemon):
        return agent.succeed(f"systemctl show -P MainPID wazuh-{daemon}").strip()


    def wait_for_daemons():
        for d in daemons:
            # Not wait_for_unit: the daemons exit with 1 on SIGTERM, so between
            # stop and start of a restart their units count as failed.
            agent.wait_until_succeeds(f"systemctl is-active wazuh-{d}", timeout=180)
        # The last thing to come up; a daemon that dies early would show below.
        agent.wait_until_succeeds(f"test -S {home}/queue/sockets/wmodules", timeout=120)
        agent.wait_until_succeeds(f"test -S {home}/queue/sockets/syscheck", timeout=120)


    start_all()

    with subtest("the binaries report their version"):
        print(agent.succeed("wazuh-control info"))
        print(agent.succeed("wazuh-agentd -V 2>&1"))

    with subtest("the agent enrolls and all daemons come up"):
        wait_for_daemons()
        agent.succeed(f"grep -x '{key}' {home}/etc/client.keys")
        agent.succeed(f"grep {'cd' * 32} {home}/etc/reenroll.secret")
        agent.succeed(f"grep '<agent_config>' {home}/etc/shared/agent.conf")
        agent.succeed("journalctl -u wazuh-modulesd | grep \"Executing 'reload' on wazuh-agent using systemctl\"")
        agent.wait_until_succeeds("journalctl -u fake-manager | grep 'POST /wazuh-manager/stateless'", timeout=120)

    with subtest("every daemon accepts the generated configuration"):
        for machine in [agent, token]:
            for d in daemons:
                print(machine.succeed(f"WAZUH_AGENT_HOME={home} {home}/bin/wazuh-{d} -t 2>&1"))

    with subtest("eBPF whodata"):
        agent.wait_until_succeeds(f"grep '(6048)' {home}/logs/ossec.log", timeout=120)
        agent.fail(f"grep '(6959)' {home}/logs/ossec.log")

    with subtest("SCA evaluates its policy"):
        agent.wait_until_succeeds(
            f"sqlite3 -readonly {home}/queue/sca/db/sca.db"
            " \"SELECT count(*) FROM sca_check WHERE result = 'Passed'\" | grep -v '^0$'",
            timeout=120,
        )

    with subtest("ownership"):
        agent.succeed(f"test $(stat -c %G:%a {home}/etc/client.keys) = wazuh:640")
        agent.succeed(f"test $(stat -c %U:%a {home}/etc/authd.pass) = root:640")
        agent.succeed(f"test $(stat -c %U:%a {home}/bin) = root:750")
        agent.succeed("test $(ps -o user= -C wazuh-agentd) = wazuh")

    with subtest("reload keeps agentd and restarts the others"):
        before = {d: pid(d) for d in daemons}
        agent.succeed("systemctl reload wazuh-agent")
        wait_for_daemons()
        after = {d: pid(d) for d in daemons}
        assert before["agentd"] == after["agentd"], (before, after)
        assert all(before[d] != after[d] for d in daemons if d != "agentd"), (before, after)

    with subtest("wazuh-control goes through systemd"):
        before = after
        agent.succeed("wazuh-control restart >&2")
        wait_for_daemons()
        after = {d: pid(d) for d in daemons}
        assert all(before[d] != after[d] for d in daemons), (before, after)
        agent.wait_until_succeeds("wazuh-control status >&2", timeout=120)

    with subtest("identity and databases survive a restart and a reboot"):
        agent.wait_until_succeeds(f"test -s {home}/queue/fim/db/fim.db", timeout=120)
        inode = agent.succeed(f"stat -c %i {home}/queue/fim/db/fim.db")
        for action in ["restart", "reboot"]:
            if action == "restart":
                agent.succeed("systemctl restart wazuh-agent.target")
            else:
                agent.shutdown()
                agent.start()
            wait_for_daemons()
            agent.succeed(f"grep -x '{key}' {home}/etc/client.keys")
            agent.succeed(f"grep {'cd' * 32} {home}/etc/reenroll.secret")
            assert inode == agent.succeed(f"stat -c %i {home}/queue/fim/db/fim.db")

    with subtest("nothing crashes"):
        # Longer than RestartSec, so that a crash after the reboot shows.
        agent.sleep(15)
        for d in daemons:
            agent.succeed(f"systemctl is-active wazuh-{d}")
            agent.succeed(f"test $(systemctl show -P NRestarts wazuh-{d}) = 0")

    with subtest("state left by 4.x is taken over"):
        # As nixos-rebuild does for changed units: stopping only the target
        # returns before the services are down, and a start that comes too soon
        # cancels the pending stop of the setup, which then does not run again.
        units = ["agent-setup", *daemons]
        agent.succeed("systemctl stop wazuh-agent.target " + " ".join(f"wazuh-{u}" for u in units))
        agent.succeed(
            f"cd {home} && rm VERSION.json && mkdir -p queue/alerts"
            " && echo 4.x > queue/fim/db/fim.db && echo 4.x > queue/syscollector/db/local.db"
            " && chown -R wazuh:wazuh ."
        )
        agent.succeed("systemd-tmpfiles --create")
        agent.succeed("systemctl start wazuh-agent.target")
        wait_for_daemons()
        agent.succeed(f"grep -x '{key}' {home}/etc/client.keys")
        agent.fail(f"test -e {home}/queue/alerts")
        agent.succeed(f"test $(stat -c %U:%a {home}/bin) = root:750")
        for db in ["fim/db/fim.db", "syscollector/db/local.db"]:
            agent.wait_until_succeeds(f"sqlite3 -readonly {home}/queue/{db} .tables", timeout=120)

    with subtest("an unusable token never leads to an unverified enrollment"):
        token.wait_until_succeeds(f"grep -i token {home}/logs/ossec.log", timeout=120)
        # By now the node has been up for as long as the subtests above took.
        token.fail("journalctl -u fake-manager | grep REQUEST")
        token.succeed("systemctl restart wazuh-agentd || true")
        token.sleep(10)
        token.fail("journalctl -u fake-manager | grep REQUEST")

    with subtest("verification without a CA is refused"):
        noca.wait_until_succeeds("journalctl -u wazuh-agentd | grep '(4118)'", timeout=120)
        noca.fail("journalctl -u fake-manager | grep REQUEST")

    with subtest("no daemon has logged an error"):
        agent.sleep(15)
        agent.fail(f"grep -E ': (ERROR|CRITICAL):' {home}/logs/ossec.log")
        for d in daemons:
            agent.succeed(f"systemctl is-active wazuh-{d}")
        print(agent.succeed(f"grep WARNING {home}/logs/ossec.log | sort -k3 | uniq -c -f2 || true"))
  '';
}
