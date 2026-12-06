"""Manual subscription synchronization; no session or privileged operations."""
import argparse
import datetime
import getpass
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import warnings

from subscription_state import (SubscriptionStore, StateError, DurabilityError, component,
                                slugify, secret_patterns, assert_public, validate_public_names,
                                STATE_VERSION, identity_label, effective_identity)
from subscription_converter import convert, ConversionError, node_identity, skipped_summary
from subscription_http import fetch, validate_url, validate_user_agent, FetchError, MAX_URL


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def encode(outbound):
    return json.dumps(outbound, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def names_for(entries, previous, url=None, *, extra_outbounds=(), indices=None):
    """Preserve retained endpoint-aware identities; reject duplicates."""
    patterns = secret_patterns([outbound for _, outbound in entries] + list(extra_outbounds), url)
    by_identity = {}
    positions = {}
    for position, (label, outbound) in enumerate(entries):
        kind = outbound["type"]
        # Check every label against all known values, not just its own password.
        assert_public(label or outbound["server"], patterns)
        identity = node_identity(label, outbound)
        index = indices[position] if indices is not None else position + 1
        if identity in by_identity:
            reason = ("Duplicate proxy entry" if outbound == by_identity[identity]
                      else "Ambiguous duplicate node identity")
            raise StateError(f"entries {positions[identity]} and {index} ({kind}): {reason} (same identity)")
        by_identity[identity] = outbound
        positions[identity] = index
    old = {effective_identity(entry): slug for slug, entry in previous.items()}
    allocated = set(previous)
    result = {}
    for identity, outbound in sorted(by_identity.items()):
        if identity in old:
            slug = old[identity]
        else:
            label = identity_label(identity) or "-".join(identity)
            slug = slugify(label)[:64] or outbound["type"]
            if slug in allocated:
                base = slug[:47]
                suffix = hashlib.sha256(encode(identity)).hexdigest()
                for size in range(8, 17, 2):
                    slug = base + "-" + suffix[:size]
                    if slug not in allocated:
                        break
                else:
                    raise StateError("Node name collision")
            allocated.add(slug)
        assert_public(slug, patterns)
        result[slug] = {"identity": list(identity), "outbound": outbound}
    return result


MAX_SCHEMA_BATCH_PROFILES = 64
MAX_SCHEMA_BATCH_BYTES = 512 * 1024


def validate_profiles(entries, contract, *, indices=None):
    """Validate each source and use bounded native schema checks, without dialing.

    sing-box check calls box.New, which constructs every outbound (not just
    route.final). Independent admitted outbounds cannot refer to other tags.
    Keep the standalone TUN/DNS/route template; only synthetic validation tags
    differ. The real runtime still checks a single exact pinned configuration.
    """
    deadline = time.monotonic() + 60
    with tempfile.TemporaryDirectory(prefix="vpn-route-validate-") as tmp:
        path = Path(tmp) / "sing-box.json"
        batch = []
        batch_indices = []
        size = 0

        def check_batch():
            if not batch:
                return
            protocols = "/".join(sorted({item["type"] for item in batch}))
            context = (f"entries {batch_indices[0]}–{batch_indices[-1]}: " if batch_indices else "")
            config = contract.standalone_config(batch[0])
            config["outbounds"] = [dict(item, tag="tunnel" if i == 0 else f"validate-{i}")
                                   for i, item in enumerate(batch)]
            try:
                encoded = contract.canonical_json(config)
                if len(encoded) > MAX_SCHEMA_BATCH_BYTES:
                    raise ValueError("schema batch too large")
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(encoded)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired("sing-box check", 60)
                subprocess.run([os.environ["VPN_ROUTE_SINGBOX_BIN"], "check", "-c", str(path)],
                               timeout=remaining, check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                raise StateError(context + "Subscription sing-box schema validation timed out") from None
            except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, RecursionError):
                raise StateError(context + f"Invalid or unsupported {protocols} profile batch (sing-box schema check)") from None

        for position, (_, outbound) in enumerate(entries):
            protocol = outbound.get("type") if isinstance(outbound, dict) else None
            if protocol not in ("vless", "vmess", "trojan", "shadowsocks"):
                protocol = "proxy"
            try:
                pinned, _, _, _ = contract.prepare_outbound(outbound, lambda _: "192.0.2.1")
                config = contract.standalone_config(pinned)
                individual_size = len(contract.canonical_json(config))
                if individual_size > 65536:
                    raise ValueError("configuration too large")
            except (ValueError, KeyError, TypeError, OSError, AttributeError, RecursionError):
                raise StateError((f"entry {indices[position]} ({protocol}): " if indices is not None else "") +
                                 f"Invalid or unsupported {protocol} profile (structural validation)") from None
            if batch and (len(batch) >= MAX_SCHEMA_BATCH_PROFILES or
                          size + individual_size > MAX_SCHEMA_BATCH_BYTES):
                check_batch()
                batch.clear()
                batch_indices.clear()
                size = 0
            batch.append(pinned)
            if indices is not None:
                batch_indices.append(indices[position])
            size += individual_size
        check_batch()


def counts(before, after, unsupported):
    old = {effective_identity(entry): entry["outbound"] for entry in before.values()}
    new = {effective_identity(entry): entry["outbound"] for entry in after.values()}
    common = old.keys() & new.keys()
    unchanged = sum(old[k] == new[k] for k in common)
    return (f"added={len(new.keys() - old.keys())} updated={len(common) - unchanged} "
            f"unchanged={unchanged} removed={len(old.keys() - new.keys())} unsupported={unsupported}")


def synchronize(store, name, manual_names, contract, *, add=False, url=None, user_agent=None):
    component(name)
    with store.writer(name) as writer:
        try:
            old = writer.load()
        except FileNotFoundError:
            old = None
        if add and old is not None:
            raise StateError("Subscription already exists")
        if not add and old is None:
            raise StateError("Unknown subscription")
        if old is not None:
            url, user_agent = old["url"], old["user_agent"]
        before = old["profiles"] if old else {}
        attempt = now()
        try:
            body = fetch(url, user_agent, ca_file=os.environ.get("VPN_ROUTE_SUBSCRIPTION_CA_FILE"))
            skipped, indices = [], []
            entries, unsupported = convert(body, skipped=skipped, indices=indices)
            old_ids = {effective_identity(item) for item in before.values()}
            supported_ids = {node_identity(label, outbound): index
                             for (label, outbound), index in zip(entries, indices)}
            skipped_ids = {}
            skipped_outbounds = []
            for protocol, reason, identity, outbound, index, credentials in skipped:
                if identity is None:
                    # Known unsupported schemes are disjoint from all stored
                    # protocols. No fuzzy cross-protocol matching.
                    continue
                if identity in supported_ids or identity in skipped_ids:
                    other = supported_ids.get(identity, skipped_ids.get(identity))
                    first, second = sorted((other, index))
                    raise StateError(f"entries {first} and {second} ({protocol}): Ambiguous duplicate node identity ({reason})")
                if identity in old_ids:
                    raise StateError(f"entry {index} ({protocol}): Previously supported profile became unsupported ({reason})")
                skipped_ids[identity] = index
                skipped_outbounds.append(outbound)
                skipped_outbounds.extend({"password": value} for value in credentials)
            after = names_for(entries, before, url, extra_outbounds=skipped_outbounds, indices=indices)
            manual = manual_names()
            if any(name + "/" + slug in manual for slug in after):
                raise StateError("Managed profile name collides with a manual profile")
            validate_profiles(entries, contract, indices=indices)
            document = {"version": STATE_VERSION, "url": url, "user_agent": user_agent,
                        "last_attempt_at": attempt, "last_success_at": now(),
                        "last_result": "success", "profiles": after}
            validate_public_names(document)
            writer.publish(document)
        except DurabilityError:
            raise
        except (FetchError, ConversionError, StateError, OSError, ValueError, RecursionError):
            if old is not None:
                # Best effort only; never replace the last known good profiles.
                try:
                    writer.publish(dict(old, last_attempt_at=attempt, last_result="failed"))
                except (StateError, OSError):
                    pass
            raise
        return counts(before, after, unsupported) + skipped_summary(skipped)


class SubscriptionParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostics can echo a URL mistakenly passed as argv.
        super().error("Invalid subscription arguments")


def parser():
    p = SubscriptionParser(prog="vpn-route subscription",
                           description="Manually synchronize private HTTPS proxy subscriptions")
    sub = p.add_subparsers(dest="action", required=True, parser_class=SubscriptionParser)
    add = sub.add_parser("add", help="Register and synchronize")
    add.add_argument("name")
    add.add_argument("-U", "--url-stdin", action="store_true", help="Read URL from standard input")
    add.add_argument("-A", "--user-agent", help="Optional HTTP User-Agent")
    sub.add_parser("list", help="List local subscriptions")
    update = sub.add_parser("update", help="Synchronize existing subscriptions")
    group = update.add_mutually_exclusive_group(required=True)
    group.add_argument("name", nargs="?")
    group.add_argument("-a", "--all", action="store_true")
    sub.add_parser("remove", help="Remove local subscription").add_argument("name")
    return p


def read_url(from_stdin):
    try:
        if from_stdin:
            data = sys.stdin.read(MAX_URL + 2)
            if len(data) > MAX_URL + 1 or sys.stdin.read(1):
                raise StateError("Invalid subscription URL input")
            lines = data.splitlines()
            if not lines or any(line.strip() for line in lines[1:]):
                raise StateError("Expected one subscription URL")
            url = lines[0]
        else:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                url = getpass.getpass("Subscription HTTPS URL: ")
        validate_url(url)
        return url
    except (getpass.GetPassWarning, EOFError, OSError, UnicodeError):
        raise StateError("Cannot read subscription URL privately; use --url-stdin") from None


def show(store):
    result = 0
    for name in store.names():
        try:
            doc = store.load(name)
            # Metadata from a corrupted file is untrusted; never print arbitrary strings.
            def timestamp(value):
                try:
                    return datetime.datetime.fromisoformat(value).isoformat(timespec="seconds")
                except (ValueError, TypeError):
                    return "-"
            status = doc["last_result"] if doc["last_result"] in ("success", "failed") else "invalid"
            print(f"{name}\t{len(doc['profiles'])}\t{timestamp(doc['last_success_at'])}\t"
                  f"{timestamp(doc['last_attempt_at'])}\t{status}")
        except (StateError, OSError):
            print(f"{name}\tinvalid")
            result = 1
    return result


def main(args, profile_dir, manual_names, contract):
    options = parser().parse_args(args)
    store = SubscriptionStore(profile_dir)
    try:
        if options.action == "list":
            return show(store)
        if options.action == "remove":
            component(options.name)
            with store.writer(options.name) as writer:
                writer.remove()
            print(f"{options.name}: removed")
            return 0
        if options.action == "add":
            component(options.name)
            validate_user_agent(options.user_agent)
            url = read_url(options.url_stdin)
            result = synchronize(store, options.name, manual_names, contract, add=True,
                                 url=url, user_agent=options.user_agent)
            print(f"{options.name}: {result}")
            return 0
        names = store.names() if options.all else [component(options.name)]
        if not names:
            print("No subscriptions")
        failed = False
        for name in names:
            try:
                print(f"{name}: {synchronize(store, name, manual_names, contract)}")
            except DurabilityError:
                print(f"{name}: publication occurred, durability unconfirmed", file=sys.stderr)
                failed = True
            except (StateError, FetchError, ConversionError) as exc:
                print(f"{name}: {exc}; previous profiles preserved if present", file=sys.stderr)
                failed = True
            except (OSError, ValueError):
                print(f"{name}: synchronization failed; previous profiles preserved if present", file=sys.stderr)
                failed = True
        return int(failed)
    except DurabilityError:
        print("Subscription state changed; durability unconfirmed", file=sys.stderr)
    except FileNotFoundError:
        print("Unknown subscription", file=sys.stderr)
    except (StateError, FetchError, ConversionError) as exc:
        print(f"vpn-route: {exc}", file=sys.stderr)
    except (OSError, ValueError):
        print("vpn-route: subscription operation failed", file=sys.stderr)
    return 1


def completion(store, words):
    options = {"add": [("-U","--url-stdin"),("-A","--user-agent")],
               "update": [("-a","--all")], "remove": [], "list": []}
    if not words:
        return [("word", x, "Subscription command") for x in options] + [("word",flag,"Show help") for flag in ("-h","--help")]
    action, *rest = words
    if action not in options:
        return []
    pairs = options[action] + [("-h","--help")]
    used, positional, pending, ended = set(), [], False, False
    for token in rest:
        if pending:
            pending = False
            continue
        if ended:
            positional.append(token)
            continue
        if token == "--":
            ended = True
            continue
        flag, sep, _ = token.partition("=")
        if flag.startswith("--"):
            matches = [pair for pair in pairs if pair[1].startswith(flag)]
            if len(matches) == 1:
                pair = matches[0]
                used.add(pair)
                pending = pair[1] == "--user-agent" and not sep
            else:
                positional.append(token)
        elif token.startswith("-") and len(token)>1:
            for index in range(1,len(token)):
                pair = next((p for p in pairs if p[0] == "-"+token[index]),None)
                if pair is None:
                    positional.append(token)
                    break
                used.add(pair)
                if pair[1] == "--user-agent":
                    pending = index == len(token)-1
                    break
        else:
            positional.append(token)
    if pending:
        return [("argument", "", "User-Agent")]
    result = [] if ended else [("word", x, "Subscription option") for pair in pairs if pair not in used for x in pair]
    if action in ("update", "remove") and not positional and ("-a","--all") not in used:
        try:
            result += [("word", x, "Subscription") for x in store.names()]
        except (StateError, OSError):
            pass
    return result
