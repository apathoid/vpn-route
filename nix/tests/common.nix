# Test-only guest module; never imported by the public vpn-route module.
{ pkgs, ... }:
let
  vpnRoute = import ../package.nix { inherit pkgs; };
  probe = pkgs.writeShellApplication {
    name = "vpn-route-c05-probe";
    runtimeInputs = with pkgs; [
      python3 iproute2 wireguard-tools amneziawg-tools amneziawg-go nftables dnsmasq bind.dnsutils curl systemd util-linux procps
    ];
    runtimeEnv.C05_PRIVILEGED = vpnRoute.privilegedCommand;
    text = ''
      exec python3 ${../../tests/native/c05_lifecycle_probe.py} "$@"
    '';
  };
in {
  environment.etc."vpn-route-native-test-vm".text = "Disposable vpn-route native test guest\n";
  boot.kernelModules = [ "wireguard" "tun" "nf_tables" "nf_conntrack" ];
  users.users.vpnroute-test.isNormalUser = true;
  services.vpn-route = {
    enable = true;
    users = [ "vpnroute-test" ];
    profileDir = "/var/lib/vpn-route-test/profiles";
  };
  systemd.tmpfiles.rules = [ "d /var/lib/vpn-route-test/profiles 0700 vpnroute-test users -" ];
  environment.systemPackages = with pkgs; [
    probe util-linux procps iproute2 nftables iptables wireguard-tools amneziawg-tools
    amneziawg-go dnsmasq bind.dnsutils conntrack-tools tcpdump curl python3 jq
    vopono vpnRoute.singBox
  ];
  # Test-only host forwarding chain required by the real privileged helper.
  # The helper inserts narrowly scoped rules in this chain.
  networking.firewall.enable = false;
  networking.nftables = {
    enable = true;
    ruleset = ''
      table inet filter {
        chain forward {
          type filter hook forward priority filter; policy drop;
        }
      }
    '';
  };
  boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
  system.stateVersion = "26.05";
}
