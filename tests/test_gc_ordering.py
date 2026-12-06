"""Rootless interleavings of the production GC, without touching networking."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


HELPER = Path(__file__).resolve().parents[1] / 'src' / 'privileged.sh'
STALE = 'vo_vrabcdef-u1000'
LIVE = 'vo_vr012345-u1000'
FOREIGN = 'vo_vr123456-u1001'


def rule(namespace, handle):
    return {'rule': {'comment': f'vpn-route:{namespace}:tcp:out', 'handle': handle}}


class GcOrderingTests(unittest.TestCase):
    def exercise(self, *, rules, namespaces=(), replacement=None, scenario='normal'):
        source = HELPER.read_text(encoding='utf-8')
        # Use the real functions, not a translated model of their control flow.
        functions = source[source.index('cleanup_by_tag() {'):
                           source.index('if [[ "${1:-}" == \'--gc\'')]
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'rules').write_text(json.dumps({'nftables': rules}))
            (work / 'namespaces').write_text(''.join(f'{ns}\n' for ns in namespaces))
            (work / 'replacement').write_text(json.dumps(replacement))
            (work / 'deleted').touch()
            env = {**os.environ, 'WORK': directory, 'SCENARIO': scenario,
                   'SUDO_UID': '1000', 'VPN_ROUTE_JQ': shutil.which('jq') or 'jq'}
            fixture = r'''
set -euo pipefail
host_ip() {
  cat "$WORK/namespaces"
  if [[ "$SCENARIO" == ip-fails ]]; then return 1; fi
  # The snapshot has been read, but the caller has not used it yet.
  if [[ "$SCENARIO" == publish && ! -e "$WORK/published" ]]; then
    : > "$WORK/published"
    "$VPN_ROUTE_JQ" -r '.rule.comment | split(":")[1]' "$WORK/replacement" >> "$WORK/namespaces"
    "$VPN_ROUTE_JQ" --slurpfile new "$WORK/replacement" '.nftables += $new' "$WORK/rules" > "$WORK/next"
    mv "$WORK/next" "$WORK/rules"
  fi
}
host_nft() {
  if [[ "$1" == -j ]]; then
    cat "$WORK/rules"
    if [[ "$SCENARIO" == nft-fails ]]; then return 1; fi
  elif [[ "$1" == delete ]]; then
    local handle="${@: -1}"
    printf '%s\n' "$handle" >> "$WORK/deleted"
    if [[ "$SCENARIO" == delete-fails ]]; then return 1; fi
    "$VPN_ROUTE_JQ" --argjson h "$handle" '.nftables |= map(select(.rule.handle != $h))' "$WORK/rules" > "$WORK/next"
    mv "$WORK/next" "$WORK/rules"
    if [[ "$SCENARIO" == concurrent-delete ]]; then return 1; fi
  else
    return 99
  fi
}
'''
            result = subprocess.run(['bash', '-c', fixture + functions + '\ngc_stale\n'],
                                    env=env, capture_output=True, text=True, timeout=10)
            return (result, (work / 'deleted').read_text().splitlines(),
                    json.loads((work / 'rules').read_text())['nftables'])

    def test_publish_live_namespace_after_inventory_does_not_delete_new_rule(self):
        result, deleted, remaining = self.exercise(rules=[rule(STALE, 1)],
                                                   replacement=rule(LIVE, 2), scenario='publish')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(deleted, ['1'])
        self.assertEqual(remaining, [rule(LIVE, 2)])

    def test_recreated_name_does_not_delete_replacement_rule(self):
        result, deleted, remaining = self.exercise(rules=[rule(STALE, 1)],
                                                   replacement=rule(STALE, 2), scenario='publish')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(deleted, ['1'])
        self.assertEqual(remaining, [rule(STALE, 2)])

    def test_only_stale_rules_of_invoking_uid_are_removed(self):
        retained = [rule(LIVE, 2), rule(FOREIGN, 3), {'rule': {'handle': 4, 'comment': 'unrelated'}}]
        result, deleted, remaining = self.exercise(rules=[rule(STALE, 1), *retained], namespaces=[LIVE])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(deleted, ['1'])
        self.assertEqual(remaining, retained)

    def test_failed_namespace_inventory_never_deletes(self):
        result, deleted, _ = self.exercise(rules=[rule(STALE, 1)], scenario='ip-fails')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(deleted, [])

    def test_failed_rule_inventory_never_deletes(self):
        result, deleted, _ = self.exercise(rules=[rule(STALE, 1)], scenario='nft-fails')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(deleted, [])

    def test_concurrent_deletion_of_same_handle_is_not_failure(self):
        result, deleted, remaining = self.exercise(rules=[rule(STALE, 1)], scenario='concurrent-delete')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(deleted, ['1'])
        self.assertEqual(remaining, [])

    def test_unconfirmed_deletion_is_reported(self):
        result, deleted, remaining = self.exercise(rules=[rule(STALE, 1)], scenario='delete-fails')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(deleted, ['1'])
        self.assertEqual(remaining, [rule(STALE, 1)])
        self.assertIn('unconfirmed', result.stderr)
