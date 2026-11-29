{ config, lib, pkgs, ... }:
let
  cfg = config.services.vpn-route;
  vpnRoute = import ./package.nix { inherit pkgs; inherit (cfg) profileDir; };
in {
  options.services.vpn-route = {
    enable = lib.mkEnableOption "vpn-route and its vopono daemon";
    profileDir = lib.mkOption {
      type = lib.types.str;
      default = "/mnt/vpn/profiles";
      description = "Absolute path to mutable VPN profiles outside the Nix store. Do not put credentials in the Nix configuration.";
    };
    users = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      example = [ "alice" ];
      description = "Local user names explicitly authorized to use the privileged vpn-route helper.";
    };
  };
  config = lib.mkIf cfg.enable {
    assertions = [
      { assertion = cfg.users != [] && lib.all (u: u != "" && u != "root") cfg.users;
        message = "services.vpn-route.users must explicitly name at least one non-root user."; }
      { assertion = lib.hasPrefix "/" cfg.profileDir && !(lib.hasPrefix "/nix/store/" cfg.profileDir) && cfg.profileDir != "/nix/store";
        message = "services.vpn-route.profileDir must be an absolute path outside /nix/store."; }
      { assertion = config.security.sudo.enable;
        message = "vpn-route requires the NixOS sudo wrapper."; }
    ];
    environment.systemPackages = [ vpnRoute ];
    environment.pathsToLink = [ "/share/bash-completion" "/share/zsh" ];
    security.sudo.extraRules = [{
      users = cfg.users;
      runAs = "root";
      commands = [{
        command = vpnRoute.privilegedCommand;
        options = [ "NOPASSWD" ];
      }];
    }];
    # Preserve the user's actual controlling TTY. Never disable use_pty globally.
    security.sudo.extraConfig = ''
      Defaults!${vpnRoute.privilegedCommand} !use_pty
    '';
    systemd.services.vopono-daemon = {
      description = "vopono root daemon (vpn-route namespaces)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      path = with pkgs; [
        iproute2 nftables iptables wireguard-tools amneziawg-tools openvpn
        coreutils procps util-linux gawk gnugrep gnused
      ];
      serviceConfig = {
        Type = "simple";
        ExecStart = "${pkgs.vopono}/bin/vopono daemon";
        Restart = "on-failure";
        RestartSec = 2;
      };
    };
  };
}
