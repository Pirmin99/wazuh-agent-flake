# Eval-only check of the NixOS module: renders the units and ossec.conf for a
# few configurations and inspects them, without building Wazuh itself.
{
  pkgs,
  nixpkgs,
  module,
}:

let
  inherit (nixpkgs) lib;

  evalAgent =
    settings:
    (nixpkgs.lib.nixosSystem {
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        module
        {
          services.wazuh-agent = {
            enable = true;
          }
          // settings;
          # No bootloader or root file system needed.
          boot.isContainer = true;
          system.stateVersion = "25.11";
        }
      ];
    }).config;

  # Only the module's own options, assertions and warnings; much faster than a
  # NixOS evaluation per case.
  evalOptions =
    settings:
    (lib.evalModules {
      modules = [
        module
        "${nixpkgs}/nixos/modules/misc/assertions.nix"
        {
          options = lib.genAttrs [ "environment" "systemd" "users" ] (
            _: lib.mkOption { type = lib.types.attrsOf lib.types.raw; }
          );
          config = {
            _module.args = { inherit pkgs; };
            services.wazuh-agent = {
              enable = true;
            }
            // settings;
          };
        }
      ];
    }).config;

  # The generated ossec.conf is the restart trigger of every daemon.
  ossecConfOf = config: lib.head config.systemd.services.wazuh-agentd.restartTriggers;

  failures = config: map (a: a.message) (lib.filter (a: !a.assertion) config.assertions);

  # Discard string context: only the text is inspected, which must not pull in
  # a full Wazuh build.
  text = builtins.unsafeDiscardStringContext;

  full = evalAgent {
    managerAddress = "2001:db8::1";
    enrollmentPasswordFile = "/run/secrets/wazuh-enrollment-password";
    enrollmentTokenFile = "/run/secrets/wazuh-enrollment-token";
    managerPathPrefix = "";
    tls = {
      verificationMode = "full";
      caFile = "/etc/ssl/wazuh-ca.pem";
      clientCertificateFile = "/etc/ssl/agent.pem";
      clientKeyFile = "/run/secrets/wazuh-agent-key";
    };
  };
  minimal = evalAgent {
    managerAddress = "wazuh.example.org";
    enrollmentTokenFile = "/run/secrets/wazuh-enrollment-token";
  };
  unverified = evalAgent {
    managerAddress = "wazuh.example.org";
    tls.verificationMode = "none";
  };

  units = full.systemd.units;
  rendered = text (
    lib.concatMapStrings (name: "=== ${name} ===\n${units.${name}.text}\n") [
      "wazuh-agent.target"
      "wazuh-agent.service"
      "wazuh-agent-setup.service"
      "wazuh-execd.service"
      "wazuh-agentd.service"
      "wazuh-syscheckd.service"
      "wazuh-logcollector.service"
      "wazuh-modulesd.service"
    ]
  );

  # settings that must be refused → part of the message the user gets
  refused = [
    {
      settings.managerAddresses = [
        "wazuh1.example.org"
        "wazuh2.example.org"
      ];
      message = "exactly one manager";
    }
    {
      settings.protocol = "udp";
      message = "always talk HTTPS";
    }
    {
      settings = { };
      message = "set managerAddress";
    }
    {
      settings.managerAddress = "wazuh.example.org:1517";
      message = "must be a plain host name";
    }
    {
      settings.managerAddress = "https://wazuh.example.org/wazuh-manager";
      message = "must be a plain host name";
    }
    {
      settings.enrollmentTokenFile = ./module.nix;
      message = "world-readable Nix store";
    }
    {
      settings.tls.clientKeyFile = "${builtins.storeDir}/key.pem";
      message = "world-readable Nix store";
    }
    {
      settings.tls.clientKeyFile = "/run/secrets/key.pem";
      message = "must be set together";
    }
    {
      settings.tls = {
        verificationMode = "system";
        caFile = "/etc/ssl/wazuh-ca.pem";
      };
      message = "cannot be combined";
    }
    # Nothing to verify the manager with: a plain 4.x configuration.
    {
      settings.managerAddress = "wazuh.example.org";
      message = "accept any server";
    }
    {
      settings = {
        managerAddress = "wazuh.example.org";
        enrollmentPasswordFile = "/run/secrets/wazuh-enrollment-password";
      };
      message = "accept any server";
    }
  ];

  # settings that settle how the manager is verified, on top of managerAddress
  trusted = [
    { enrollmentTokenFile = "/run/secrets/wazuh-enrollment-token"; }
    { tls.caFile = "/etc/ssl/wazuh-ca.pem"; }
    {
      tls = {
        caFile = "/etc/ssl/wazuh-ca.pem";
        verificationMode = "full";
      };
    }
    { tls.verificationMode = "full"; }
    { tls.verificationMode = "system"; }
    { tls.verificationMode = "none"; }
  ];

  notTrusted = lib.filter (
    settings:
    let
      config = evalOptions (settings // { managerAddress = "wazuh.example.org"; });
    in
    failures config != [ ] || config.warnings != [ ]
  ) trusted;

  notRefused = lib.filter (
    case: !lib.any (lib.hasInfix case.message) (failures (evalOptions case.settings))
  ) refused;

  # settings that must be accepted with a warning → part of the warning
  warned = [
    {
      settings.managerPort = 1514;
      message = "legacy";
    }
    {
      settings.extraConfig = "<client></client>";
      message = "<client>";
    }
  ];

  notWarned = lib.filter (
    case: !lib.any (lib.hasInfix case.message) (evalOptions case.settings).warnings
  ) warned;
in

assert lib.assertMsg (failures full == [ ]) "unexpected: ${toString (failures full)}";
assert lib.assertMsg (failures minimal == [ ]) "unexpected: ${toString (failures minimal)}";
assert lib.assertMsg (failures unverified == [ ]) "unexpected: ${toString (failures unverified)}";
assert lib.assertMsg (full.warnings == [ ]) "unexpected: ${toString full.warnings}";
assert lib.assertMsg (notRefused == [ ])
  "not refused: ${lib.concatMapStringsSep ", " (c: c.message) notRefused}";
assert lib.assertMsg (notTrusted == [ ]) "not accepted: ${builtins.toJSON notTrusted}";
assert lib.assertMsg (notWarned == [ ])
  "no warning: ${lib.concatMapStringsSep ", " (c: c.message) notWarned}";

pkgs.runCommand "wazuh-module-eval-check"
  {
    inherit rendered;
    fullConf = ossecConfOf full;
    minimalConf = ossecConfOf minimal;
    unverifiedConf = ossecConfOf unverified;
    passAsFile = [ "rendered" ];
    nativeBuildInputs = [ pkgs.libxml2 ];
  }
  ''
    # "! grep" would not trip set -e.
    refute() { if grep "$@"; then echo "unexpected match: $*"; exit 1; fi; }

    grep -q -- "wazuh-agentd -f" "$renderedPath"
    grep -q "Requires=wazuh-agent-setup.service" "$renderedPath"
    grep -q "PartOf=wazuh-agent.target wazuh-agent.service" "$renderedPath"
    grep -q "Restart=on-failure" "$renderedPath"
    grep -q "WAZUH_AGENT_HOME=/var/lib/wazuh-agent" "$renderedPath"
    grep -q "ExecReload=.* kill --signal=SIGUSR1 .*wazuh-agentd.service" "$renderedPath"

    for conf in $fullConf $minimalConf $unverifiedConf; do
      xmllint --noout $conf
      # 4.x elements the 5.0 agent ignores
      refute -E "<(client|client_buffer|server|address|protocol|crypto_method|max_interval)>" $conf
    done

    xpath() { xmllint --xpath "string(/ossec_config/$2)" "$1"; }
    test "$(xpath $minimalConf agent/manager/endpoint)" = "wazuh.example.org:1517/wazuh-manager"
    test "$(xpath $minimalConf agent/enrollment/enabled)" = yes
    refute "<ssl>" $minimalConf

    test "$(xpath $unverifiedConf agent/enrollment/enabled)" = no
    test "$(xpath $unverifiedConf agent/ssl/verification_mode)" = none

    test "$(xpath $fullConf agent/manager/endpoint)" = "[2001:db8::1]:1517/"
    test "$(xpath $fullConf agent/enrollment/enabled)" = yes
    test "$(xpath $fullConf agent/enrollment/authorization_pass_path)" = etc/authd.pass
    test "$(xpath $fullConf agent/ssl/verification_mode)" = full
    test "$(xpath $fullConf agent/ssl/certificate_authorities)" = etc/manager-ca.pem
    test "$(xpath $fullConf agent/ssl/certificate)" = etc/agent-cert.pem
    test "$(xpath $fullConf agent/ssl/key)" = etc/agent-key.pem
    touch $out
  ''
