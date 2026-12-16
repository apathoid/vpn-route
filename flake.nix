{
  description = "vpn-route — per-application VPN routing using Linux network namespaces";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/f9a75f41be3a74eab55d3a7679d34ad6cc0da977";
  outputs = { self, nixpkgs, ... }:
    let
      # Native integration is currently NixOS/Linux only. Other architectures
      # are not claimed supported until their backend dependencies are verified.
      systems = [ "x86_64-linux" ];
      forSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      packages = forSystems (pkgs: let
        package = import ./nix/package.nix { inherit pkgs; };
      in {
        default = package;
        vpn-route = package;
        # Opt-in native VM test; ordinary flake checks remain rootless.
        native-c06 = import ./nix/tests/c06.nix { inherit pkgs; };
        native-c06-product = import ./nix/tests/c06-product.nix { inherit pkgs; };
      });
      nixosConfigurations.vpn-route-test = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [ ./nix/tests/manual-vm.nix ];
      };
      apps = forSystems (pkgs: let
        app = { type = "app"; program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/vpn-route"; };
      in { default = app; vpn-route = app; });
      devShells = forSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [ (python3.withPackages (ps: [ ps.rich ])) bash coreutils shellcheck git curl openssl ];
        };
      });
      checks = forSystems (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        regression = pkgs.runCommand "vpn-route-regression" {
          nativeBuildInputs = with pkgs; [ (python3.withPackages (ps: [ ps.rich ])) bash coreutils curl openssl ];
        } ''
          cp -r ${./src} src
          cp -r ${./tests} tests
          cp -r ${./completions} completions
          cp -r ${./examples} examples
          cp -r ${./scripts} scripts
          chmod -R u+w src tests completions examples scripts
          bash scripts/check-static.sh --source-only
          bash scripts/check-regression.sh
          touch "$out"
        '';
        module = let
          system = pkgs.stdenv.hostPlatform.system;
          testSystem = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [ self.nixosModules.default {
              system.stateVersion = "26.05";
              users.users.vpnroute-test = { isNormalUser = true; };
              services.vpn-route = {
                enable = true;
                users = [ "vpnroute-test" ];
                profileDir = "/var/lib/vpn-route-test/profiles";
              };
            } ];
          };
          cfg = testSystem.config;
          package = import ./nix/package.nix {
            pkgs = testSystem.pkgs;
            inherit (cfg.services.vpn-route) profileDir;
          };
          ruleMatches = rule: (rule.users or []) == [ "vpnroute-test" ]
            && (rule.runAs or "") == "root"
            && nixpkgs.lib.any (c: c.command == package.privilegedCommand
              && builtins.elem "NOPASSWD" c.options) rule.commands;
        in
          assert cfg.services.vpn-route.enable;
          assert nixpkgs.lib.any ruleMatches cfg.security.sudo.extraRules;
          # Regex evaluation cannot carry a derivation string context.
          # Strip it only from this assertion, not from the sudo rule.
          assert nixpkgs.lib.hasInfix
            (builtins.unsafeDiscardStringContext "Defaults!${package.privilegedCommand} !use_pty")
            cfg.security.sudo.extraConfig;
          assert nixpkgs.lib.any (p: p.outPath == package.outPath) cfg.environment.systemPackages;
          assert cfg.systemd.services.vopono-daemon.serviceConfig.ExecStart == "${testSystem.pkgs.vopono}/bin/vopono daemon";
          pkgs.runCommand "vpn-route-module-evaluation" {} ''touch "$out"'';
        proxySchema = let singBox = (import ./nix/package.nix { inherit pkgs; }).singBox; in pkgs.runCommand "vpn-route-proxy-native-schema" {
          nativeBuildInputs = [ pkgs.python3 pkgs.openssl pkgs.bash singBox ];
          VPN_ROUTE_SINGBOX_BIN = "${singBox}/bin/sing-box";
          VPN_ROUTE_PROXY_CONTRACT = "${./src/proxy_composite_contract.py}";
          VPN_ROUTE_SUBSCRIPTION_MODULES = "${./src}";
        } ''
          sing-box version
          python3 ${./tests/native_proxy_schema.py}
          touch "$out"
        '';
        smoke = pkgs.runCommand "vpn-route-installed-smoke" {
          nativeBuildInputs = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
        } ''
          vpn-route --help > help.txt
          vpn-route run --help > run-help.txt
          vpn-route check --help > check-help.txt
          export XDG_STATE_HOME="$TMPDIR/state"
          vpn-route subscription --help > subscription-help.txt
          vpn-route subscription add --help > subscription-add-help.txt
          vpn-route subscription list
          vpn-route subscription update --all
          vpn-route __complete subscription | grep -q update
          test ! -e "$XDG_STATE_HOME"
          test -f ${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/share/bash-completion/completions/vpn-route
          test -f ${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/share/zsh/site-functions/_vpn-route
          touch "$out"
        '';
      });
      nixosModules.default = import ./nix/module.nix;
      nixosModules.vpn-route = self.nixosModules.default;
    };
}
