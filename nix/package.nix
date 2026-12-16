{ pkgs, profileDir ? "/mnt/vpn/profiles" }:
let
  singBox = import ./sing-box.nix { inherit pkgs; };
  envexec = pkgs.writeText "vpn-route-envexec.py" (builtins.readFile ../src/envexec.py);
  proxyContract = pkgs.writeText "vpn-route-proxy-contract.py" (builtins.readFile ../src/proxy_composite_contract.py);
  compositeModule = pkgs.writeText "vpn-route-composite.py" (builtins.readFile ../src/composite.py);
  dnsContract = pkgs.writeText "vpn-route-composite-dns-contract.py" (builtins.readFile ../src/composite_dns_contract.py);
  policyContract = pkgs.writeText "vpn-route-composite-policy.py" (builtins.readFile ../src/composite_policy.py);
  nativePolicy = pkgs.writeText "vpn-route-composite-native-policy.py" (builtins.readFile ../src/composite_native_policy.py);
  dohForwarder = pkgs.writeText "vpn-route-composite-doh-forwarder.py" (builtins.readFile ../src/composite_doh_forwarder.py);
  compositePrivileged = pkgs.writeText "vpn-route-composite-privileged.py" (builtins.readFile ../src/composite_privileged.py);
  # Composite DNS must stay resolvable when the host's systemd-resolved socket
  # directory is masked, including systems where /etc/resolv.conf is a symlink.
  compositeResolv = pkgs.writeText "vpn-route-composite-resolv.conf" ''
    nameserver 127.0.0.1
    options timeout:2 attempts:2
  '';
  # Immutable scripts: the only NOPASSWD delegation is this fixed helper.
  privileged = pkgs.writeShellApplication {
    name = "vpn-route-privileged";
    # jq programs contain $variables inside single-quoted Bash strings.
    # writeShellApplication prepends commands, so a file-wide ShellCheck
    # directive in privileged.sh is not treated as file-wide anymore.
    # Exclude only this false positive; all other checks remain active.
    excludeShellChecks = [ "SC2016" ];
    runtimeInputs = with pkgs; [ coreutils gawk gnugrep gnused iproute2 jq nftables util-linux wireguard-tools amneziawg-tools amneziawg-go dnsmasq ] ++ [ singBox ];
    runtimeEnv = {
      VPN_ROUTE_SETPRIV = "${pkgs.util-linux}/bin/setpriv";
      VPN_ROUTE_PYTHON = "${pkgs.python3}/bin/python3";
      VPN_ROUTE_ENVEXEC = "${envexec}";
      VPN_ROUTE_IP = "${pkgs.iproute2}/bin/ip";
      VPN_ROUTE_NFT = "${pkgs.nftables}/bin/nft";
      VPN_ROUTE_WG = "${pkgs.wireguard-tools}/bin/wg";
      VPN_ROUTE_AWG = "${pkgs.amneziawg-tools}/bin/awg";
      VPN_ROUTE_AMNEZIAWG_GO = "${pkgs.amneziawg-go}/bin/amneziawg-go";
      VPN_ROUTE_JQ = "${pkgs.jq}/bin/jq";
      VPN_ROUTE_NSENTER = "${pkgs.util-linux}/bin/nsenter";
      VPN_ROUTE_SINGBOX = "${singBox}/bin/sing-box";
      VPN_ROUTE_DNSMASQ = "${pkgs.dnsmasq}/bin/dnsmasq";
      VPN_ROUTE_DNS_CONTRACT = "${dnsContract}";
      VPN_ROUTE_POLICY_CONTRACT = "${policyContract}";
      VPN_ROUTE_NATIVE_POLICY = "${nativePolicy}";
      VPN_ROUTE_DOH_FORWARDER = "${dohForwarder}";
      VPN_ROUTE_DOH_CA_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
      VPN_ROUTE_COMPOSITE_HELPER = "${compositePrivileged}";
      VPN_ROUTE_PROXY_CONTRACT = "${proxyContract}";
    };
    text = builtins.readFile ../src/privileged.sh;
  };
  session = pkgs.writeShellApplication {
    name = "vpn-route-session";
    runtimeInputs = with pkgs; [ coreutils curl ];
    runtimeEnv.VPN_ROUTE_PRIVILEGED_BIN = "${privileged}/bin/vpn-route-privileged";
    text = builtins.readFile ../src/session.sh;
  };
  subscriptionModules = pkgs.linkFarm "vpn-route-subscription-modules" [
    { name = "proxy_composite_contract.py"; path = proxyContract; }
    { name = "subscription_state.py"; path = ../src/subscription_state.py; }
    { name = "subscription_converter.py"; path = ../src/subscription_converter.py; }
    { name = "subscription_http.py"; path = ../src/subscription_http.py; }
    { name = "subscriptions.py"; path = ../src/subscriptions.py; }
    { name = "check_state.py"; path = ../src/check_state.py; }
    { name = "check_control.py"; path = ../src/check_control.py; }
    { name = "check_display.py"; path = ../src/check_display.py; }
    { name = "list_display.py"; path = ../src/list_display.py; }
  ];
  cliPython = pkgs.python3.withPackages (ps: [ ps.rich ]);
  script = pkgs.writeText "vpn-route-cli.py" (builtins.readFile ../src/cli.py);
  launcher = pkgs.writeShellApplication {
    name = "vpn-route";
    runtimeInputs = with pkgs; [ coreutils pkg-config vopono bubblewrap curl iputils ] ++ [ singBox cliPython ];
    runtimeEnv = {
      VPN_ROUTE_PROFILE_DIR = profileDir;
      VPN_ROUTE_SUBSCRIPTION_MODULES = "${subscriptionModules}";
      VPN_ROUTE_SUBSCRIPTION_CA_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
      VPN_ROUTE_SESSION_BIN = "${session}/bin/vpn-route-session";
      VPN_ROUTE_PRIVILEGED_BIN = "${privileged}/bin/vpn-route-privileged";
      VPN_ROUTE_SINGBOX_BIN = "${singBox}/bin/sing-box";
      VPN_ROUTE_VOPONO_BIN = "${pkgs.vopono}/bin/vopono";
      VPN_ROUTE_BWRAP_BIN = "${pkgs.bubblewrap}/bin/bwrap";
      VPN_ROUTE_COMPOSITE_MODULE = "${compositeModule}";
      VPN_ROUTE_DNS_CONTRACT = "${dnsContract}";
      VPN_ROUTE_POLICY_CONTRACT = "${policyContract}";
      VPN_ROUTE_PROXY_CONTRACT = "${proxyContract}";
      VPN_ROUTE_COMPOSITE_RESOLV_CONF = "${compositeResolv}";
    };
    text = ''
      exec ${cliPython}/bin/python3 ${script} "$@"
    '';
  };
in
# writeShellApplication is backed by writeTextFile (a buildCommand), so
# postInstall hooks on launcher do not run. Attach completion data through a
# separate buildEnv instead, keeping the existing immutable root helper.
(pkgs.symlinkJoin {
  name = "vpn-route";
  paths = [ launcher ];
  postBuild = ''
    mkdir -p "$out/share/bash-completion/completions" \
             "$out/share/zsh/site-functions"
    ln -s ${../completions/vpn-route.bash} \
      "$out/share/bash-completion/completions/vpn-route"
    ln -s ${../completions/_vpn-route} \
      "$out/share/zsh/site-functions/_vpn-route"
  '';
}).overrideAttrs (old: {
  passthru = (old.passthru or {}) // {
    privilegedCommand = "${privileged}/bin/vpn-route-privileged";
    inherit singBox;
  };
})
