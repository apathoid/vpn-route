#!/usr/bin/env python3
"""Offline C02 subscription benchmark against the configured real sing-box.

Run with VPN_ROUTE_SINGBOX_BIN pointing at the packaged backend. No DNS,
network connections, sudo or real credentials. Use only synthetic state.
"""
import importlib.util
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
import uuid

src = Path(os.environ.get("VPN_ROUTE_SUBSCRIPTION_MODULES", Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(src))
import subscriptions as sub
from subscription_converter import convert
from subscription_state import STATE_VERSION

cli_file = Path(os.environ.get("VPN_ROUTE_CLI_SOURCE", src / "cli.py"))
spec = importlib.util.spec_from_file_location("benchmark_cli", cli_file)
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
contract = cli.proxy_contract_module()
url = "https://example.invalid/synthetic-token"


def elapsed(fn):
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start


def feed(count, prefix="node"):
    return "\n".join(f"vless://{uuid.uuid5(uuid.NAMESPACE_DNS, f'{prefix}-{i}.example.invalid')}@{prefix}-{i}.example.invalid:443"
                     f"?security=tls&type=tcp#{prefix}-{i:04d}-synthetic-profile-for-catalog-benchmark"
                     for i in range(count)).encode()


def publish(store, name, profiles):
    document = {"version":STATE_VERSION,"url":url,"user_agent":None,"last_attempt_at":None,
                "last_success_at":None,"last_result":"success","profiles":profiles}
    with store.writer(name) as writer:
        writer.publish(document)


def discovery():
    entries, seconds = elapsed(cli.profiles)
    completion, complete_seconds = elapsed(lambda: cli.completion_suggestions(["run"]))
    assert completion
    return len(entries), seconds, complete_seconds


def main():
    original_run = subprocess.run
    print("C02R benchmark: size convert_s identity_s validation_s native_processes validation_status publication_s discovery_s completion_s peak_self_KiB peak_child_KiB", flush=True)
    with tempfile.TemporaryDirectory(prefix="vpn-route-benchmark-") as tmp:
        root = Path(tmp)
        profile_dir = root / "profiles"
        profile_dir.mkdir()
        with patch.dict(os.environ, {"VPN_ROUTE_PROFILE_DIR":str(profile_dir),
                                    "XDG_STATE_HOME":str(root/"state")}):
            store = sub.SubscriptionStore(profile_dir)
            for size in (20, 100, 500, 1000):
                (entries, skipped), conversion = elapsed(lambda: convert(feed(size)))
                assert not skipped
                profiles, identity = elapsed(lambda: sub.names_for(entries, {}, url))
                calls = 0

                def counted_run(*args, **kwargs):
                    nonlocal calls
                    calls += 1
                    return original_run(*args, **kwargs)

                start = time.perf_counter()
                status = "PASS"
                try:
                    with patch.object(sub.subprocess, "run", counted_run):
                        sub.validate_profiles(entries, contract)
                except sub.StateError:
                    status = "FAILED_OR_TIMEOUT"
                validation = time.perf_counter()-start
                # Measure the local catalog independently even if schema validation
                # timed out. This synthetic publication is NOT production sync.
                _, publication = elapsed(lambda: publish(store, "fixture", profiles))
                count, discover, complete = discovery()
                assert count == size
                print(f"C02R PERF {size} {conversion:.4f} {identity:.4f} {validation:.4f} "
                      f"{calls} {status} {publication:.4f} {discover:.4f} {complete:.4f} "
                      f"{resource.getrusage(resource.RUSAGE_SELF).ru_maxrss} "
                      f"{resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}", flush=True)
            with store.writer("fixture") as writer:
                writer.remove()
            for index in range(5):
                entries, _ = convert(feed(200, f"node{index}"))
                publish(store, f"fixture{index}", sub.names_for(entries, {}, url))
            count, discover, complete = discovery()
            assert count == 1000
            print(f"C02R PERF multi=5x200 discovery_s={discover:.4f} completion_s={complete:.4f} "
                  f"peak_self_KiB={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}", flush=True)


if __name__ == "__main__":
    main()
