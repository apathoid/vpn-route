# Dedicated local QEMU guest; no host configuration or credentials imported.
{ lib, ... }:
{
  imports = [ ../module.nix ./common.nix ];
  networking.hostName = "vpn-route-test";
  # The base configuration must also evaluate for flake check; the VM
  # variant supplies its own root filesystem and boots directly via QEMU.
  fileSystems."/" = { device = lib.mkDefault "tmpfs"; fsType = lib.mkDefault "tmpfs"; };
  boot.loader.grub.enable = false;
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
