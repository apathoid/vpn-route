# Keep the locked system package and dependencies. Backport the exact upstream
# fix only to the reviewed affected release; use the native package thereafter.
# Upstream: https://github.com/SagerNet/sing-box/commit/39501357a
{ pkgs }:
let
  base = pkgs.sing-box;
in
if base.version == "1.14.4" then
  base.overrideAttrs (old: {
    patches = (old.patches or []) ++ [ ./patches/sing-box-reality-39501357.patch ];
  })
else if pkgs.lib.versionAtLeast base.version "1.14.6" then base
else throw "vpn-route: sing-box package needs the reviewed REALITY ClientHello fix (use 1.14.4 with backport or a fixed release >= 1.14.6)"
