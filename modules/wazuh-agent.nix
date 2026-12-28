# modules/wazuh-agent.nix
#
# NixOS module for the Wazuh agent.
#
# Runtime state layout (nothing outside this path):
#   /var/lib/wazuh-agent/   — persistent state: logs, queue, client.keys,
#                              reenroll.secret, certs, ossec.conf, databases,
#                              PID files, sockets
#
# The Nix store holds binaries, SCA policies, and default templates (read-only).
#
# Service design:
#   wazuh-agent.target groups one unit per daemon.  Each daemon runs in the
#   foreground (-f) as a Type=simple service, so systemd supervises it
#   directly: crashes are noticed and restarted, stop kills the cgroup, and
#   no pkill/pgrep machinery is needed.  wazuh-agent-setup.service prepares
#   /var/lib/wazuh-agent (config, policies, symlinks) before any daemon
#   starts and re-runs on nixos-rebuild switch.
#
#   wazuh-agent.service runs nothing itself.  It exists because the agent
#   calls "systemctl reload|restart wazuh-agent" on itself, for example to
#   apply a group configuration pushed by the manager; it passes both on to
#   the daemon units.
#
# Ownership:
#   Same as upstream's installer: directories that root-run daemons execute
#   or load files from belong to root, so the unprivileged wazuh user (which
#   wazuh-agentd drops to) cannot replace anything root later runs.

{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.wazuh-agent;
  pkg = cfg.package;

  home = "/var/lib/wazuh-agent";

  # 5.0 folds address, port and URL prefix into a single <endpoint>. A bare
  # IPv6 literal needs brackets there.
  isBareIPv6 = addr: lib.length (lib.splitString ":" addr) > 2 && !lib.hasPrefix "[" addr;
  managerHost =
    if cfg.managerAddress == null then
      ""
    else if isBareIPv6 cfg.managerAddress then
      "[${cfg.managerAddress}]"
    else
      cfg.managerAddress;
  endpoint = "${managerHost}:${toString cfg.managerPort}/${cfg.managerPathPrefix}";

  enrollmentEnabled =
    cfg.autoEnroll || cfg.enrollmentPasswordFile != null || cfg.enrollmentTokenFile != null;

  # Options naming files whose content must stay out of the Nix store. Always
  # rendered with toString: interpolating a path literal would copy it there.
  secretFiles = {
    inherit (cfg) enrollmentPasswordFile enrollmentTokenFile;
    "tls.clientKeyFile" = cfg.tls.clientKeyFile;
  };

  # Only what is set: without any of it the agent picks its own default, see
  # the description of tls.verificationMode. The files are copied by
  # wazuh-agent-setup so that the unprivileged wazuh-agentd can read them.
  tlsConf = lib.concatStrings (
    lib.optional (
      cfg.tls.verificationMode != null
    ) "      <verification_mode>${cfg.tls.verificationMode}</verification_mode>\n"
    ++ lib.optional (
      cfg.tls.caFile != null
    ) "      <certificate_authorities>etc/manager-ca.pem</certificate_authorities>\n"
    ++ lib.optionals (cfg.tls.clientCertificateFile != null) [
      "      <certificate>etc/agent-cert.pem</certificate>\n"
      "      <key>etc/agent-key.pem</key>\n"
    ]
  );

  ossecConf = pkgs.writeText "ossec.conf" ''
    <ossec_config>

      <!-- ── Manager connection ─────────────────────────────────────── -->
      <agent>
        <manager>
          <endpoint>${lib.escapeXML endpoint}</endpoint>
        </manager>
        ${lib.optionalString (tlsConf != "") "<ssl>\n${tlsConf}    </ssl>"}
        <notify_time>10</notify_time>
        <auto_restart>yes</auto_restart>
        <enrollment>
          <enabled>${if enrollmentEnabled then "yes" else "no"}</enabled>
          ${lib.optionalString (
            cfg.enrollmentPasswordFile != null
          ) "<authorization_pass_path>etc/authd.pass</authorization_pass_path>"}
        </enrollment>
      </agent>

      <!-- Remote upgrades run upstream's DEB/RPM installer; the package comes
           from Nix here. -->
      <agent-upgrade>
        <enabled>no</enabled>
      </agent-upgrade>

      <!-- ── Rootkit detection ───────────────────────────────────────── -->
      <rootcheck>
        <disabled>${if cfg.enableRootcheck then "no" else "yes"}</disabled>
        <frequency>43200</frequency>
        <skip_nfs>yes</skip_nfs>
      </rootcheck>

      <!-- ── System inventory ───────────────────────────────────────── -->
      <wodle name="syscollector">
        <disabled>no</disabled>
        <interval>1h</interval>
        <scan_on_start>yes</scan_on_start>
        <hardware>yes</hardware>
        <os>yes</os>
        <network>yes</network>
        <packages>yes</packages>
        <ports all="no">yes</ports>
        <processes>yes</processes>
        <synchronization>
          <enabled>yes</enabled>
          <interval>5m</interval>
          <integrity_interval>24h</integrity_interval>
        </synchronization>
      </wodle>

      <!-- ── File integrity monitoring ──────────────────────────────── -->
      <syscheck>
        <disabled>${if cfg.enableSyscheck then "no" else "yes"}</disabled>
        <frequency>43200</frequency>
        <directories>/etc,/usr/bin,/usr/sbin</directories>
        <directories>/bin,/sbin,/boot</directories>
        <!-- NixOS-specific: watch the live system profile -->
        <directories>/run/current-system</directories>
        <ignore>/etc/mtab</ignore>
        <ignore>/etc/hosts.deny</ignore>
        <ignore>/etc/mail/statistics</ignore>
        <ignore>/etc/random-seed</ignore>
        <ignore>/etc/random.seed</ignore>
        <ignore>/etc/adjtime</ignore>
        <ignore>/etc/httpd/logs</ignore>
        <ignore>/etc/utmpx</ignore>
        <ignore>/etc/wtmpx</ignore>
        <ignore>/etc/cups/certs</ignore>
        <ignore>/etc/dumpdates</ignore>
        <ignore>/etc/svc/volatile</ignore>
        <ignore>/sys/kernel/security</ignore>
        <ignore>/sys/kernel/debug</ignore>
        <ignore type="sregex">.log$|.swp$</ignore>
        <nodiff type="sregex">^/etc/ssl/private/|^/etc/pki/tls/private/</nodiff>
        <nodiff>/etc/shadow</nodiff>
        <nodiff>/etc/shadow-</nodiff>
        <nodiff>/etc/gshadow</nodiff>
        <nodiff>/etc/gshadow-</nodiff>
        <skip_nfs>yes</skip_nfs>
        <skip_dev>yes</skip_dev>
        <skip_proc>yes</skip_proc>
        <skip_sys>yes</skip_sys>
        <process_priority>10</process_priority>
        <max_eps>50</max_eps>
        <synchronization>
          <enabled>yes</enabled>
          <interval>5m</interval>
          <integrity_interval>24h</integrity_interval>
        </synchronization>
      </syscheck>

      <!-- ── Log collection ─────────────────────────────────────────── -->
      <localfile>
        <log_format>syslog</log_format>
        <location>logs/active-responses.log</location>
      </localfile>
      <!-- systemd journal — best source on NixOS -->
      <localfile>
        <log_format>journald</log_format>
        <location>journald</location>
      </localfile>
      <localfile>
        <log_format>command</log_format>
        <command>df -P</command>
        <frequency>360</frequency>
      </localfile>
      <localfile>
        <log_format>full_command</log_format>
        <command>netstat -tan |grep LISTEN |grep -v 127.0.0.1 | sort</command>
        <frequency>360</frequency>
      </localfile>
      <localfile>
        <log_format>full_command</log_format>
        <command>last -n 5</command>
        <frequency>360</frequency>
      </localfile>

      <!-- ── Active response ────────────────────────────────────────── -->
      <active-response>
        <disabled>no</disabled>
      </active-response>

      <!-- ── Security Configuration Assessment ─────────────────────── -->
      <sca>
        <enabled>${if cfg.enableSca then "yes" else "no"}</enabled>
        <scan_on_start>yes</scan_on_start>
        <interval>12h</interval>
        <policies>
          ${lib.concatMapStrings (p: "<policy>ruleset/sca/${p}</policy>\n          ") cfg.scaPolicies}
        </policies>
      </sca>

      ${cfg.extraConfig}

    </ossec_config>
  '';

  systemctl = "${config.systemd.package}/bin/systemctl";

  # The daemons drop privileges themselves; the sets below are what they need
  # after the drop.  The same for every daemon, except for what a daemon lists
  # in extraCapabilities.
  capabilities = [
    "CAP_NET_RAW"
    "CAP_NET_ADMIN"
    "CAP_SYS_PTRACE"
    "CAP_DAC_READ_SEARCH"
    "CAP_DAC_OVERRIDE"
    "CAP_SETGID"
    "CAP_SETUID"
    "CAP_CHOWN"
    # The daemons chmod their databases on start, whoever owns them.
    "CAP_FOWNER"
  ];

  environment = [
    # Without this the daemons take the directory above their own binary,
    # which is the read-only store.
    "WAZUH_AGENT_HOME=${home}"
    # logcollector dlopens libsystemd for the journald log format.
    "LD_LIBRARY_PATH=${pkgs.systemd}/lib"
  ];

  # PATH for the daemons: active responses (execd: iptables, passwd), SCA
  # policy commands and the command/full_command localfiles above (df,
  # netstat, last) run external tools. NixOS adds coreutils, grep, sed,
  # findutils and systemd to every service by itself.
  daemonPath = with pkgs; [
    bash
    gawk
    iptables
    nettools
    procps
    shadow
    util-linux
  ];

  # Start order mirrors wazuh-control: execd, agentd, syscheckd,
  # logcollector, modulesd.  Ordering only (After=), no Requires= between
  # daemons, so one crashing never takes the others down.
  daemons = {
    wazuh-execd = {
      description = "Wazuh Agent Active Response Daemon";
      after = [ ];
    };
    wazuh-agentd = {
      description = "Wazuh Agent Manager Connection Daemon";
      after = [
        "wazuh-execd.service"
        "network-online.target"
      ];
      wants = [ "network-online.target" ];
      # Before every start, not once in the setup unit: wazuh-agentd deletes a
      # token the manager has rejected, and a start that finds neither token
      # nor CA would go on to enroll without verifying the manager. Once the
      # CA is there the token has served its purpose.
      serviceConfig = lib.optionalAttrs (cfg.enrollmentTokenFile != null) {
        ExecStartPre = pkgs.writeShellScript "wazuh-agent-enrollment-token" ''
          if [ ! -e ${home}/etc/certs/root-ca.pem ]; then
            install -m 0600 -o root -g root \
              ${lib.escapeShellArg (toString cfg.enrollmentTokenFile)} \
              ${home}/etc/enrollment_token
          fi
        '';
      };
    };
    wazuh-syscheckd = {
      description = "Wazuh Agent File Integrity Monitoring Daemon";
      after = [ "wazuh-agentd.service" ];
      # Loads the eBPF program of <whodata><provider>ebpf</provider>.
      extraCapabilities = [
        "CAP_BPF"
        "CAP_PERFMON"
      ];
    };
    wazuh-logcollector = {
      description = "Wazuh Agent Log Collection Daemon";
      after = [
        "wazuh-agentd.service"
        "systemd-journald.service"
      ];
    };
    wazuh-modulesd = {
      description = "Wazuh Agent Modules Daemon";
      after = [ "wazuh-agentd.service" ];
    };
  };

  mkDaemonService = name: daemon: {
    inherit (daemon) description;
    after = [ "wazuh-agent-setup.service" ] ++ daemon.after;
    requires = [ "wazuh-agent-setup.service" ];
    wants = daemon.wants or [ ];
    partOf = [
      "wazuh-agent.target"
      "wazuh-agent.service"
    ];
    wantedBy = [ "wazuh-agent.target" ];
    path = daemonPath;

    # Restart on nixos-rebuild switch when the generated config changes,
    # not only when the unit file itself does.
    restartTriggers = [ ossecConf ];

    serviceConfig = (daemon.serviceConfig or { }) // {
      Type = "simple";
      ExecStart = "${pkg}/opt/wazuh-agent/bin/${name} -f";
      WorkingDirectory = home;
      User = "root";
      Restart = "on-failure";
      RestartSec = "10s";
      LimitNOFILE = 65536;
      Environment = environment;
      AmbientCapabilities = capabilities ++ (daemon.extraCapabilities or [ ]);
      CapabilityBoundingSet = capabilities ++ (daemon.extraCapabilities or [ ]);
    };
  };

in
{

  imports = [
    (lib.mkRemovedOptionModule [ "services" "wazuh-agent" "managerAddresses" ] ''
      Wazuh 5.0 agents connect to exactly one manager; the 4.x failover list
      no longer exists. Set services.wazuh-agent.managerAddress to that manager,
      or to a load balancer in front of the cluster nodes.
    '')
    (lib.mkRemovedOptionModule [ "services" "wazuh-agent" "protocol" ] ''
      Wazuh 5.0 agents always talk HTTPS over TCP. Remove the option.
    '')
  ];

  options.services.wazuh-agent = {

    enable = lib.mkEnableOption "Wazuh security agent";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The wazuh-agent package to use.";
      default = pkgs.callPackage ../pkgs/wazuh-agent { };
      defaultText = lib.literalExpression "pkgs.callPackage ../pkgs/wazuh-agent {}";
    };

    managerAddress = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        IP address or hostname of the Wazuh manager, or of a load balancer in
        front of a manager cluster. Only the host: port and URL prefix have
        their own options.
      '';
      example = "wazuh.example.org";
    };

    managerPort = lib.mkOption {
      type = lib.types.port;
      default = 1517;
      description = ''
        HTTPS port of the Wazuh manager. Carries events as well as enrollment;
        the 4.x ports 1514 and 1515 are not used by 5.0 agents.
      '';
    };

    managerPathPrefix = lib.mkOption {
      type = lib.types.strMatching "([^/[:space:]]([^[:space:]]*[^/[:space:]])?)?";
      default = "wazuh-manager";
      description = ''
        URL path prefix the manager serves its endpoints under, without
        leading or trailing slash. Must match <remote><https><global_prefix>
        on the manager; an empty string stands for a manager without prefix.
      '';
    };

    tls = {
      verificationMode = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "full"
            "certificate"
            "system"
            "none"
          ]
        );
        default = null;
        description = ''
          How the manager's TLS certificate is verified: "full" checks CA and
          hostname, "certificate" only the CA, "system" checks CA and hostname
          against the CAs trusted by the operating system, "none" nothing.

          With null the agent decides at startup: "certificate" when caFile is
          set, "full" once an enrollment token has installed the CA. Without
          either it would accept any server, so null then fails evaluation.

          "full" and "certificate" need a CA: caFile, enrollmentTokenFile or an
          existing /var/lib/wazuh-agent/etc/certs/root-ca.pem. If there is none
          the agent refuses to start.
        '';
      };

      caFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = ''
          PEM bundle with the CA that signed the manager's certificate. Not
          needed with enrollmentTokenFile, which makes the agent fetch and pin
          the CA and follow later CA rotations; a caFile is never updated by
          the manager.
        '';
        example = lib.literalExpression "./wazuh-root-ca.pem";
      };

      clientCertificateFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = "PEM client certificate presented to the manager (mTLS). Requires clientKeyFile.";
      };

      clientKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = "Private key of clientCertificateFile. Must be a runtime path outside the Nix store.";
        example = "/run/secrets/wazuh-agent-key";
      };
    };

    enableSyscheck = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable file integrity monitoring.";
    };

    enableRootcheck = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable rootkit detection.";
    };

    autoEnroll = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Let the agent enroll itself with the manager, and re-enroll when the
        manager no longer knows its key. Implied by enrollmentTokenFile and
        enrollmentPasswordFile.
      '';
    };

    enrollmentTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        File containing an enrollment token created on a 5.0 manager. The
        recommended way to enroll: the agent verifies the manager against the
        CA the token pins and installs that CA for all later connections. An
        agent that already has a client.keys but no CA only installs the CA
        and keeps its identity.

        Must be a runtime path outside the Nix store (agenix, sops-nix, ...).
        The file is not read any more once the agent has the CA.
      '';
      example = "/run/secrets/wazuh-enrollment-token";
    };

    enrollmentPasswordFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        File containing the shared enrollment (authd) password, for managers
        with <auth><use_password> enabled. Copied to etc/authd.pass on service
        start. Does not establish trust in the manager by itself: combine it
        with the tls options, or prefer enrollmentTokenFile.

        Must be a runtime path outside the Nix store (agenix, sops-nix, ...).
      '';
      example = "/run/secrets/wazuh-enrollment-password";
    };

    enableSca = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable Security Configuration Assessment.";
    };

    scaPolicies = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "generic/sca_distro_independent_linux.yml" ];
      description = "List of SCA policy files to evaluate, relative to /var/lib/wazuh-agent/ruleset/sca/.";
    };

    extraConfig = lib.mkOption {
      type = lib.types.lines;
      default = "";
      description = "Raw XML appended inside <ossec_config> verbatim.";
      example = ''
        <localfile>
          <log_format>syslog</log_format>
          <location>/var/log/nginx/access.log</location>
        </localfile>
      '';
    };

  };

  config = lib.mkIf cfg.enable {

    assertions = [
      {
        assertion = cfg.managerAddress != null;
        message = "services.wazuh-agent: set managerAddress.";
      }
      {
        assertion =
          cfg.managerAddress == null
          || builtins.match "[^/:[:space:]]+|\\[[^][:space:]]+]" cfg.managerAddress != null
          || (isBareIPv6 cfg.managerAddress && builtins.match "[^][/[:space:]]+" cfg.managerAddress != null);
        message = ''
          services.wazuh-agent.managerAddress must be a plain host name or IP address, got "${toString cfg.managerAddress}".
          Use managerPort and managerPathPrefix for the other parts of the endpoint.
        '';
      }
      {
        assertion = (cfg.tls.clientCertificateFile == null) == (cfg.tls.clientKeyFile == null);
        message = "services.wazuh-agent.tls: clientCertificateFile and clientKeyFile must be set together.";
      }
      {
        assertion = !(cfg.tls.verificationMode == "system" && cfg.tls.caFile != null);
        message = ''services.wazuh-agent.tls: caFile cannot be combined with verificationMode = "system"; the agent refuses to start.'';
      }
      {
        # Only the unset mode falls back to no verification. An explicit "full"
        # or "certificate" without a CA makes the agent refuse to start.
        assertion =
          cfg.tls.verificationMode != null || cfg.tls.caFile != null || cfg.enrollmentTokenFile != null;
        message = ''
          services.wazuh-agent: nothing tells the agent how to verify the manager's TLS certificate, so it would
          accept any server. Set one of:
            - enrollmentTokenFile: the token pins the manager's CA
            - tls.caFile together with tls.verificationMode = "full"
            - tls.verificationMode = "full" alone, if /var/lib/wazuh-agent/etc/certs/root-ca.pem already exists
            - tls.verificationMode = "system", for a certificate from a publicly trusted CA
            - tls.verificationMode = "none", to accept any server
        '';
      }
    ]
    ++ lib.mapAttrsToList (name: file: {
      assertion = file == null || !lib.hasPrefix builtins.storeDir (toString file);
      message = ''
        services.wazuh-agent.${name} points into the world-readable Nix store. Use a string with a
        runtime path such as "/run/secrets/...", not a path literal.
      '';
    }) secretFiles;

    warnings =
      lib.optional (cfg.managerPort == 1514 || cfg.managerPort == 1515) ''
        services.wazuh-agent.managerPort is ${toString cfg.managerPort}, which a 5.0 manager uses for the legacy
        protocol of 4.x agents. 5.0 agents need its HTTPS port, 1517 by default.
      ''
      ++
        map
          (tag: ''
            services.wazuh-agent.extraConfig contains <${tag}>, which Wazuh 5.0 ignores. See the migration
            notes in the README of wazuh-agent-flake.
          '')
          (
            lib.filter (tag: lib.hasInfix "<${tag}>" cfg.extraConfig) [
              "client"
              "client_buffer"
              "labels"
            ]
          );

    users.users.wazuh = {
      isSystemUser = true;
      group = "wazuh";
      description = "Wazuh agent daemon user";
      inherit home;
    };
    users.groups.wazuh = { };

    systemd = {

      # Created by systemd-tmpfiles on boot and on nixos-rebuild switch, which
      # also corrects the ownership of directories left by 4.x. Owners and
      # modes follow upstream's installer (src/init/inst-functions.sh).
      tmpfiles.settings.wazuh-agent =
        let
          dir = user: mode: {
            d = {
              inherit user mode;
              group = "wazuh";
            };
          };
        in
        lib.mapAttrs' (path: lib.nameValuePair "${home}${path}") {
          "" = dir "root" "0750";
          "/active-response" = dir "root" "0750";
          "/active-response/bin" = dir "root" "0750";
          "/backup" = dir "root" "0750";
          "/bin" = dir "root" "0750";
          "/etc" = dir "root" "0770";
          # The agent replaces its own CA here when the manager publishes a new
          # one, and must not be able to touch root's files next to it.
          "/etc/certs" = dir "root" "1770";
          "/etc/shared" = dir "root" "0770";
          # Holds the modern.bpf.o symlink; wazuh-syscheckd resolves the BPF
          # object relative to its cwd, which is this directory's parent.
          "/lib" = dir "root" "0750";
          "/logs" = dir "wazuh" "0770";
          "/logs/wazuh" = dir "wazuh" "0750";
          "/queue" = dir "wazuh" "0770";
          "/queue/agent_info" = dir "wazuh" "0750";
          "/queue/agent_info/db" = dir "wazuh" "0750";
          "/queue/diff" = dir "wazuh" "0750";
          "/queue/fim" = dir "wazuh" "0750";
          "/queue/fim/db" = dir "wazuh" "0750";
          "/queue/logcollector" = dir "wazuh" "0750";
          "/queue/rids" = dir "wazuh" "0750";
          "/queue/sca" = dir "wazuh" "0750";
          "/queue/sca/db" = dir "wazuh" "0750";
          "/queue/sockets" = dir "wazuh" "0770";
          "/queue/syscollector" = dir "wazuh" "0750";
          "/queue/syscollector/db" = dir "wazuh" "0750";
          "/ruleset" = dir "root" "0750";
          "/ruleset/sca" = dir "root" "0750";
          "/tmp" = dir "root" "1770";
          "/var" = dir "root" "0750";
          "/var/audit" = dir "root" "0750";
          "/var/incoming" = dir "root" "0770";
          "/var/run" = dir "root" "0770";
          "/var/upgrade" = dir "root" "0750";
          "/var/wodles" = dir "root" "0770";
          "/wodles" = dir "root" "0750";
        };

      targets.wazuh-agent = {
        description = "Wazuh Security Agent";
        wantedBy = [ "multi-user.target" ];
      };

      services = {

        # ── Setup: sync config into /var/lib/wazuh-agent ───────────────────
        # Runs as root before any daemon; re-runs on every start and on
        # nixos-rebuild switch, so config changes take effect immediately.
        wazuh-agent-setup = {
          description = "Wazuh Security Agent setup";
          partOf = [ "wazuh-agent.target" ];
          wantedBy = [ "wazuh-agent.target" ];

          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = pkgs.writeShellScript "wazuh-agent-setup" ''
              set -eu
              cd ${home}
              share=${pkg}/opt/wazuh-agent

              # ── Upgrade from 4.x ───────────────────────────────────────────
              # VERSION.json exists since 5.0. Like upstream's packages, drop the
              # inventory databases with the 4.x schema; they are rebuilt by the
              # next scan. client.keys and everything else is kept.
              if [ ! -e VERSION.json ]; then
                rm -f queue/fim/db/fim.db queue/syscollector/db/local.db
                rm -rf queue/alerts
              fi
              install -m 0440 -o root -g wazuh $share/VERSION.json VERSION.json

              # ── Config files ───────────────────────────────────────────────
              install -m 0640 -o root -g wazuh ${ossecConf} etc/ossec.conf
              install -m 0640 -o root -g wazuh $share/etc/internal_options.conf etc/
              install -m 0640 -o root -g wazuh \
                $share/queue/syscollector/norm_config.json queue/syscollector/
              if [ ! -e etc/local_internal_options.conf ]; then
                install -m 0640 -o root -g wazuh $share/etc/local_internal_options.conf etc/
              fi

              # Create empty client.keys on first run; preserved on restarts
              # so enrollment survives a service restart.
              if [ ! -e etc/client.keys ]; then
                install -m 0640 -o root -g wazuh /dev/null etc/client.keys
              fi

              # ── Secrets and certificates ───────────────────────────────────
              # Removing an option removes the copy.
              ${lib.concatStringsSep "\n" (
                lib.mapAttrsToList
                  (
                    name: file:
                    if file == null then
                      "rm -f etc/${name}"
                    else
                      "install -m 0640 -o root -g wazuh ${lib.escapeShellArg file} etc/${name}"
                  )
                  {
                    "authd.pass" = lib.mapNullable toString cfg.enrollmentPasswordFile;
                    "agent-key.pem" = lib.mapNullable toString cfg.tls.clientKeyFile;
                    # Public, so a path literal may go through the store.
                    "agent-cert.pem" = lib.mapNullable (f: "${f}") cfg.tls.clientCertificateFile;
                    "manager-ca.pem" = lib.mapNullable (f: "${f}") cfg.tls.caFile;
                  }
              )}

              # ── Log files ──────────────────────────────────────────────────
              # Whichever daemon logs first would otherwise create them as root.
              for log in ossec.log ossec.json active-responses.log; do
                if [ ! -e logs/$log ]; then
                  install -m 0660 -o wazuh -g wazuh /dev/null logs/$log
                fi
              done

              # ── SCA policies ───────────────────────────────────────────────
              # Refresh the shipped ones, keep any the user added next to them.
              cp -rT --no-preserve=mode,ownership $share/ruleset/sca ruleset/sca
              chown -R root:wazuh ruleset/sca
              chmod -R u=rwX,g=rX,o= ruleset/sca

              # ── Links into the store ───────────────────────────────────────
              # The daemons look these up relative to their home: bin/ for
              # wazuh-control, active-response/bin/ for responses, and
              # lib/modern.bpf.o for eBPF whodata. libbpf.so needs no link:
              # libfimebpf.so finds it through its own rpath.
              find bin active-response/bin -maxdepth 1 -type l -delete
              ln -sfn -t bin $share/bin/*
              ln -sfn -t active-response/bin $share/active-response/bin/*
              ln -sfn $share/lib/modern.bpf.o lib/modern.bpf.o

              # ── Clean up stale runtime state ───────────────────────────────
              rm -f var/run/wazuh-*.pid
            '';
          };
        };

        # ── Handle for the agent's own "systemctl reload|restart" ──────────
        wazuh-agent = {
          description = "Wazuh Security Agent control";
          partOf = [ "wazuh-agent.target" ];
          wantedBy = [ "wazuh-agent.target" ];
          # Also brings the daemons back after "systemctl stop wazuh-agent".
          wants = map (name: "${name}.service") (lib.attrNames daemons);

          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${pkgs.coreutils}/bin/true";
            # As "wazuh-control reload": wazuh-agentd stays up and is told by
            # SIGUSR1 that the other daemons run with the new configuration.
            ExecReload = [
              "${systemctl} restart ${
                lib.concatMapStringsSep " " (name: "${name}.service") (
                  lib.remove "wazuh-agentd" (lib.attrNames daemons)
                )
              }"
              "${systemctl} kill --signal=SIGUSR1 --kill-whom=main wazuh-agentd.service"
            ];
            TimeoutStartSec = 180;
            # No process has this PID file as its own. wazuh-control reads the
            # property to see that this installation runs under systemd, and
            # then uses systemctl instead of starting daemons outside of it.
            PIDFile = "${home}/var/run/wazuh-agentd.pid";
          };
        };

      }
      // lib.mapAttrs mkDaemonService daemons;

    };

    # Make wazuh-control and wazuh-agent-auth available system-wide.
    environment.systemPackages = [ pkg ];

  };
}
