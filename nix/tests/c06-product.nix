# Fast independent packaged CLI/helper/guardian acceptance in disposable VM.
{ pkgs }:
pkgs.testers.runNixOSTest {
  name = "vpn-route-c06-product";
  nodes.machine = { ... }: {
    imports = [ ../module.nix ./common.nix ];
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
    virtualisation.vlans = [];
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("vopono-daemon.service")
    print(machine.succeed("vpn-route --help"))
    print(machine.succeed("vpn-route-c06-policy-syntax-probe"))
    for scenario in ("static", "static-host", "dynamic-vpn", "dynamic-host"):
        print(machine.succeed("vpn-route-c06-product-static-probe --scenario " + scenario))
  '';
}
