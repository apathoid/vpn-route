{ pkgs }:
pkgs.testers.runNixOSTest {
  name = "vpn-route-c05-lifecycle";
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
    status, output = machine.execute("vpn-route-c05-probe")
    print(output, flush=True)
    assert status == 0, "C05 probe returned " + str(status)
  '';
}
