# Unified package requirement: the runtime schema and REALITY fix are verified
# with the locked 1.14.4 and later fixed releases. Older schemas are unverified.
# Upstream: https://github.com/SagerNet/sing-box/commit/39501357a
{ pkgs }:
let
  base = pkgs.sing-box;
  fix = ./patches/sing-box-reality-39501357.patch;
in
if base.version == "1.14.4" then
  base.overrideAttrs (old: {
    # Apply after existing downstream patches. A follows input may already
    # carry the exact upstream change. Reverse dry-run verifies that case.
    postPatch = (old.postPatch or "") + ''
      if patch --force --fuzz=0 -p1 -R --dry-run < ${fix} >/dev/null 2>&1; then
        echo "vpn-route: REALITY upstream fix already present"
      else
        patch --batch --forward --fuzz=0 -p1 < ${fix}
      fi
      patch --force --fuzz=0 -p1 -R --dry-run < ${fix} >/dev/null
    '';
  })
else if pkgs.lib.versionAtLeast base.version "1.14.5" then base
else throw "vpn-route requires sing-box >= 1.14.4 (shared runtime schema and REALITY compatibility; older nixpkgs inputs are not supported)"
