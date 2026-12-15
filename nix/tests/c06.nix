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
    failed = []
    for mode in ("wg", "awg", "wg-proxy", "proxy-wg", "proxy", "awg-proxy", "proxy-awg"):
        status, output = machine.execute("vpn-route-native-probe --backend " + mode)
        print(output)
        if status != 0:
            failed.append(mode)
    assert not failed, f"Native feasibility failures: {failed}"
  '';
}
