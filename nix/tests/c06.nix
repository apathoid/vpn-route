{ pkgs }:
pkgs.testers.runNixOSTest {
  name = "vpn-route-c06-tunnels";
  nodes.machine = { ... }: {
    imports = [ ../module.nix ./common.nix ];
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
    virtualisation.vlans = [];
  };
  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    print(machine.succeed("vpn-route --help"))
    print(machine.succeed("vpn-route-c06-policy-syntax-probe"))
    failed = []
    for mode in ("wg", "awg", "wg-proxy", "proxy-wg", "proxy", "awg-proxy", "proxy-awg", "proxy3"):
        status, output = machine.execute("vpn-route-native-probe --backend " + mode)
        print(output)
        if status != 0:
            failed.append(mode)
    for label, command in (("wg-active", "vpn-route-native-probe --active-flows"),
                           ("dns-privileges", "vpn-route-dns-privilege-probe")):
        status, output = machine.execute(command)
        print(output)
        if status != 0:
            failed.append(label)
    machine.wait_for_unit("vopono-daemon.service")
    status, output = machine.execute("vpn-route-direct-probe")
    print(output)
    if status != 0:
        failed.append("vopono-direct")
    for scenario in ("static", "static-host", "dynamic-vpn", "dynamic-host"):
        status, output = machine.execute("vpn-route-c06-product-static-probe --scenario " + scenario)
        print(output)
        if status != 0:
            failed.append("packaged-product-" + scenario)
    assert not failed, f"Native feasibility/product failures: {failed}"
  '';
}
