{ pkgs }:
let
  guest = { ... }: {
    imports = [ ../module.nix ./common.nix ];
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
    virtualisation.vlans = [];
  };
in pkgs.testers.runNixOSTest {
  name = "vpn-route-c05-lifecycle";
  # A retained namespace in one experiment must never be force-deleted to
  # make the other proceed. Separate clean guests isolate those outcomes.
  nodes.guardian = guest;
  nodes.explicit = guest;
  testScript = ''
    failures = []
    for node, phase in [(guardian, "guardian"), (explicit, "explicit")]:
        try:
            node.start()
            node.wait_for_unit("multi-user.target")
            node.wait_for_unit("vopono-daemon.service")
            status, output = node.execute("vpn-route-c05-probe --phase " + phase)
            print("C05 phase " + phase + " status " + str(status), flush=True)
            print(output, flush=True)
            if status != 0:
                failures.append(phase + ": " + str(status))
        except Exception as exc:
            print("C05 guest " + phase + " failed: " + str(exc), flush=True)
            failures.append(phase + ": guest failure")
        finally:
            node.shutdown()
    assert not failures, "C05 failed phases: " + ", ".join(failures)
  '';
}
