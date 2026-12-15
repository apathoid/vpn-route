{ pkgs }:
pkgs.testers.runNixOSTest {
  name = "vpn-route-c06-wg-awg";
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
    print(machine.succeed("vpn-route-native-probe"))
    print(machine.succeed("vpn-route-native-probe --backend awg"))
  '';
}
