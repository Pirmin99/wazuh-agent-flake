{
  description = "Wazuh agent for NixOS";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
    in
    {

      # ── The package ──────────────────────────────────────────────────────────
      # Build with:  nix build .#wazuh-agent
      packages.${system} = {
        wazuh-agent = pkgs.callPackage ./pkgs/wazuh-agent { };
        default = self.packages.${system}.wazuh-agent;

        # Boots the module in a VM.  Not among the checks, because it needs the
        # full Wazuh build.  Run with:  nix build .#vm-test
        vm-test = pkgs.testers.runNixOSTest (
          import ./tests/vm.nix { module = self.nixosModules.wazuh-agent; }
        );
      };

      # Overlay so consumers can get the package through their own pkgs:
      #   nixpkgs.overlays = [ wazuh.overlays.default ];
      overlays.default = final: prev: {
        wazuh-agent = final.callPackage ./pkgs/wazuh-agent { };
      };

      nixosModules.wazuh-agent = import ./modules/wazuh-agent.nix;

      nixosModules.default = self.nixosModules.wazuh-agent;

      formatter.${system} = pkgs.nixfmt-tree;

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          nixfmt
          statix
          deadnix
          jq
          nix-prefetch-github
        ];
      };

      # Regenerate pkgs/wazuh-agent/deps.json for a version bump:
      #   nix run .#update -- 5.0.1
      apps.${system}.update = {
        type = "app";
        program = nixpkgs.lib.getExe (
          pkgs.writeShellApplication {
            name = "update-deps";
            runtimeInputs = with pkgs; [
              gnumake
              git
              curl
              jq
              nix
              nix-prefetch-github
            ];
            text = builtins.readFile ./scripts/update-deps.sh;
          }
        );
      };

      # Fast, does not build Wazuh.  Run with:  nix flake check
      checks.${system}.module = import ./tests/module.nix {
        inherit pkgs nixpkgs;
        module = self.nixosModules.wazuh-agent;
      };

    };
}
