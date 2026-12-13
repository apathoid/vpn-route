# Dedicated local QEMU guest; no host configuration or credentials imported.
{ lib, ... }:
{
  imports = [ ../module.nix ./common.nix ];
  networking.hostName = "vpn-route-test";
  virtualisation.vmVariant = {
    services.getty.autologinUser = "root";
    virtualisation = {
      memorySize = 4096;
      cores = 4;
      graphics = false;
      diskImage = null;
      useNixStoreImage = true;
      sharedDirectories = lib.mkForce {};
      restrictNetwork = true;
      forwardPorts = [];
    };
  };
}
