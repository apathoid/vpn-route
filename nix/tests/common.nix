# Test-only guest module; never imported by the public vpn-route module.
{ pkgs, ... }:
let
  vpnRoute = import ../package.nix { inherit pkgs; };
  probe = pkgs.writeShellApplication {
    name = "vpn-route-native-probe";
    runtimeInputs = with pkgs; [
      python3 iproute2 wireguard-tools amneziawg-tools amneziawg-go nftables dnsmasq bind.dnsutils curl systemd
    ] ++ [ vpnRoute.singBox ];
    text = ''
      exec python3 ${../../tests/native/c06_wireguard_probe.py} "$@"
    '';
  };
  directProbe = pkgs.writeShellApplication {
    name = "vpn-route-direct-probe";
    runtimeInputs = with pkgs; [
      python3 iproute2 nftables dnsmasq bind.dnsutils curl systemd util-linux coreutils wireguard-tools vopono
    ];
    text = ''
      exec python3 ${../../tests/native}/c06_direct_probe.py
    '';
  };
  productProbe = pkgs.writeShellApplication {
    name = "vpn-route-c06-product-static-probe";
    runtimeInputs = with pkgs; [
      python3 iproute2 wireguard-tools nftables dnsmasq bind.dnsutils
      curl systemd util-linux coreutils vopono
    ];
    text = ''
      exec python3 ${../../tests/native}/c06_product_static_probe.py
    '';
  };
  policyProbe = pkgs.writeShellApplication {
    name = "vpn-route-c06-policy-syntax-probe";
    runtimeInputs = with pkgs; [ python3 iproute2 nftables dnsmasq systemd ];
    text = ''
      export VPN_ROUTE_NATIVE_POLICY=${../../src/composite_native_policy.py}
      exec python3 ${../../tests/native}/c06_policy_syntax_probe.py
    '';
  };
  dnsProbe = pkgs.writeShellApplication {
    name = "vpn-route-dns-privilege-probe";
    runtimeInputs = with pkgs; [
      python3 iproute2 nftables dnsmasq bind.dnsutils systemd util-linux
    ];
    text = ''
      exec python3 ${../../tests/native}/c06_dns_privilege_probe.py
    '';
  };
in {
  environment.etc."vpn-route-native-test-vm".text = "Disposable vpn-route native test guest\n";
  boot.kernelModules = [ "wireguard" "tun" "nf_tables" "nf_conntrack" "dummy" ];
  users.users.vpnroute-test.isNormalUser = true;
  services.vpn-route = {
    enable = true;
    users = [ "vpnroute-test" ];
    profileDir = "/var/lib/vpn-route-test/profiles";
  };
  systemd.tmpfiles.rules = [ "d /var/lib/vpn-route-test/profiles 0700 vpnroute-test users -" ];
  environment.systemPackages = with pkgs; [
    probe directProbe dnsProbe policyProbe productProbe iproute2 nftables iptables wireguard-tools amneziawg-tools
    amneziawg-go dnsmasq bind.dnsutils conntrack-tools tcpdump curl python3 jq
    vopono vpnRoute.singBox
  ];
  system.stateVersion = "26.05";
}
