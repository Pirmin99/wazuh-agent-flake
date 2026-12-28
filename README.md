# wazuh-agent flake

NixOS flake that builds the Wazuh agent from source and provides a NixOS
module with a contained runtime layout (everything lives under
`/var/lib/wazuh-agent`).

This version packages **Wazuh 5.0.0**. Its agents only work with a 5.x manager;
read [Migrating from 4.x](#migrating-from-4x-to-50) before you update.

The agent runs as one systemd unit per daemon, grouped under
`wazuh-agent.target`, so systemd supervises and restarts each daemon
individually:

    systemctl status 'wazuh-*'
    systemctl restart wazuh-agent.target
    systemctl reload wazuh-agent      # keeps the manager connection up

AI helped to create this module. Contributions welcome.

#### Add to flake inputs:

    wazuh-agent = {
        url = "github:Pirmin99/wazuh-agent-flake";
        inputs.nixpkgs.follows = "nixpkgs";
    };

#### Add this to imports:

    inputs.wazuh-agent.nixosModules.wazuh-agent

### Minimal configuration:

    services.wazuh-agent = {
        enable = true;
        managerAddress = "wazuh.example.org";
        enrollmentTokenFile = "/run/secrets/wazuh-enrollment-token";
    };

### Optional parameters:

| parameter                 | default value                            | description                                                                    |
| :------------------------ | :--------------------------------------: | :----------------------------------------------------------------------------- |
| managerPort               | 1517                                     | HTTPS port of the manager, for events and enrollment                           |
| managerPathPrefix         | wazuh-manager                            | URL prefix of the manager's endpoints (`global_prefix` there); "" for none     |
| tls.verificationMode      | null                                     | full, certificate, system or none; null needs a token or a CA, see below       |
| tls.caFile                | null                                     | CA that signed the manager's certificate; not needed with an enrollment token  |
| tls.clientCertificateFile | null                                     | Client certificate for mTLS                                                    |
| tls.clientKeyFile         | null                                     | Private key of the client certificate (runtime path)                           |
| autoEnroll                | false                                    | Enroll with the manager; implied by the two options below                      |
| enrollmentTokenFile       | null                                     | File with an enrollment token of a 5.0 manager (runtime path)                  |
| enrollmentPasswordFile    | null                                     | File with the shared enrollment password (runtime path)                        |
| enableSyscheck            | true                                     | Enable file integrity monitoring                                               |
| enableRootcheck           | true                                     | Enable rootkit detection                                                       |
| enableSca                 | true                                     | Enable Security Configuration Assessment                                       |
| scaPolicies               | generic/sca_distro_independent_linux.yml | List of SCA policy files to evaluate, relative to `ruleset/sca/`               |
| extraConfig               | ""                                       | Raw XML appended inside <ossec_config>                                         |

The "runtime path" options refuse files in the Nix store, which every local
user can read. Pass a string such as `"/run/secrets/..."`, not a path literal.

### TLS verification

You have to say how the agent verifies the manager, otherwise evaluation fails.
One of these is enough:

- `enrollmentTokenFile`: the token pins the manager's CA; CA and host name are
  checked
- `tls.caFile` and `tls.verificationMode = "full"`: the same with your own copy
  of the CA. With `caFile` alone the agent does not check the host name.
- `tls.verificationMode = "system"`: the manager has a certificate from a
  publicly trusted CA
- `tls.verificationMode = "none"`: accept any server

`"full"` without `caFile` or a token is for agents that already have
`/var/lib/wazuh-agent/etc/certs/root-ca.pem`; without that file the agent
refuses to start.

### Enrollment

With a token (recommended): create an enrollment token on the 5.0 manager and
point `enrollmentTokenFile` at it, as in the minimal configuration above. The
token pins the manager's CA. The agent installs that CA in
`/var/lib/wazuh-agent/etc/certs/root-ca.pem` and the file is not read again.

With the shared password, if the manager has `<auth><use_password>` enabled:

    services.wazuh-agent = {
        enable = true;
        managerAddress = "wazuh.example.org";
        enrollmentPasswordFile = "/run/secrets/wazuh-enrollment-password";
        tls.caFile = ./wazuh-root-ca.pem;
        tls.verificationMode = "full";
    };

By hand, with `wazuh-agentd` stopped (`agent-auth` no longer exists). Set
`tls.verificationMode = "full"`; the token installs the CA it needs:

    sudo systemctl stop wazuh-agent.target
    sudo wazuh-agent-auth --token-file /path/to/token   # or the token on stdin
    sudo systemctl start wazuh-agent.target

`client.keys`, `reenroll.secret`, the certificates and the local databases stay
in `/var/lib/wazuh-agent` across restarts, rebuilds and reboots.

### Who changed a file (whodata)

The module lets `wazuh-syscheckd` use the kernel's eBPF interface, so no audit
daemon is needed:

    services.wazuh-agent.extraConfig = ''
        <syscheck>
            <directories whodata="yes">/etc/nixos</directories>
            <whodata>
                <provider>ebpf</provider>
            </whodata>
        </syscheck>
    '';

Upstream's default provider is `audit`, so the `<whodata>` part is required.

### Migrating from 4.x to 5.0

**A 5.0.0 agent cannot talk to a 4.14 manager.** 5.x agents use HTTPS on port
1517 only, which 4.x managers do not offer. The other way round works for the
time of the migration: 4.x agents can report to a 5.x manager if its legacy
listener (1514/1515) is enabled, without inventory, FIM and SCA state or
vulnerability detection. So:

1. Set up the 5.x manager first. A 4.x manager cannot be upgraded in place. It
   must not be older than the agents.
2. Bring the agents to at least 4.14.0; upstream supports no upgrade from
   anything older.
3. Only then switch hosts to this version of the flake.

Until the manager is there, pin the flake to a 4.x release:

    url = "github:Pirmin99/wazuh-agent-flake/4.14.11";

What changes in the configuration:

| 4.x                              | 5.0                                                                              |
| :------------------------------- | :------------------------------------------------------------------------------- |
| managerAddresses                 | removed, evaluation fails. Set `managerAddress` to one manager or load balancer   |
| protocol                         | removed, evaluation fails. Always HTTPS                                          |
| managerPort = 1514               | default is now 1517; 1514 and 1515 give a warning                                |
| managerAddress = "host:port"     | refused; use `managerPort` and `managerPathPrefix`                               |
| only managerAddress              | evaluation fails until you configure trust, see [TLS](#tls-verification)         |
| only enrollmentPasswordFile      | the same; add `tls.*` or switch to `enrollmentTokenFile`                         |
| `<client>` in extraConfig        | warning; the agent reads `<agent>` now                                           |
| `<client_buffer>`, `<labels>`    | warning; ignored by the agent                                                    |
| `agent-auth`                     | `wazuh-agent-auth`                                                               |
| `WAZUH_HOME`                     | `WAZUH_AGENT_HOME`                                                               |

An enrolled agent keeps its id and key, provided the new manager knows them.
With `enrollmentTokenFile` it only fetches the CA. On the first start the FIM
and inventory databases are dropped, as upstream's packages do, and rebuilt by
the next scan. Directories that root executes from now belong to root instead
of the `wazuh` user.

Upgrades pushed by the manager (WPK) are disabled, since the agent comes from
the Nix store.

### Development

    nix build .#wazuh-agent   # build the package (fully sandboxed)
    nix flake check           # eval checks of the module, does not build Wazuh
    nix build .#vm-test       # boot the module in VMs (needs KVM, builds Wazuh)
    nix fmt                   # format
    nix fmt -- --ci           # same, but fails if a file was not formatted
    nix develop               # shell with nixfmt, statix, deadnix
    nix run .#update -- 5.x.y # prefetch all hashes for a version bump (writes pkgs/wazuh-agent/deps.json)

GitHub Actions runs the format check, `nix flake check` and the VM test on every
push and pull request, see `.github/workflows/ci.yml`.
