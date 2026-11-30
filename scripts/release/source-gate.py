#!/usr/bin/env python3
"""Publish immutable Hashtree source refs, verify cold Linux readback, and advance release refs.

Subcommands:
  publish <plan.json>      Publisher host (inside host lease): push only refs/tags/haps-source/<HEAD>.
  verify-cold <plan.json>  Linux cgroup v2 host: cold-clone with empty config/data and run git fsck.
  publish-refs <plan.json> Publisher host (after registry byte-equality): push branch/tags then default branch.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

if not __debug__ or sys.version_info < (3, 11):
    raise RuntimeError('Python >=3.11 without optimization is required')

DEFAULT_RELAYS = [
    'wss://temp.iris.to',
    'wss://nos.lol',
    'wss://relay.snort.social',
    'wss://relay.primal.net',
]
DEFAULT_BLOSSOM_READ_SERVERS = [
    'https://upload.iris.to',
    'https://cdn.iris.to',
    'https://blossom.primal.net',
]


def sha256_file(path: Path) -> str:
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify_helper(helpers: Path, expected_sha256: str) -> Path:
    helper = helpers / 'git-remote-htree'
    actual = sha256_file(helper)
    assert actual == expected_sha256, f'git-remote-htree digest mismatch: {actual}'
    return helper


def parse_refs(output: str):
    refs = {}
    symref = None
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == 'ref:' and parts[2] == 'HEAD':
            symref = parts[1]
        elif len(parts) == 2 and (parts[1] == 'HEAD' or parts[1].startswith('refs/')):
            refs[parts[1]] = parts[0]
    return refs, symref


def check_clean_head(root: Path, head: str) -> str:
    actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True, timeout=15).strip()
    assert actual == head, f'HEAD mismatch: {actual} != {head}'
    dirty = subprocess.check_output(['git', 'status', '--porcelain'], cwd=root, text=True, timeout=15).strip()
    assert not dirty, 'working tree must be clean'
    return subprocess.check_output(['git', 'rev-parse', f'{head}^{{tree}}'], cwd=root, text=True, timeout=15).strip()


def check_cgroup_v2() -> Path:
    group = Path('/sys/fs/cgroup') / Path('/proc/self/cgroup').read_text().strip()[3:].lstrip('/')
    limits = {key: (group / key).read_text().strip() for key in ('memory.max', 'memory.swap.max', 'cpu.max')}
    assert limits == {'memory.max': '1073741824', 'memory.swap.max': '0', 'cpu.max': '100000 100000'}, limits
    return group


class Runner:
    def __init__(self, out: Path, prefix: str, plan: dict):
        self.out = out
        self.prefix = prefix
        self.plan = plan
        self.started = time.monotonic()
        self.initial = shutil.disk_usage(out).free
        self.minimum = self.initial
        self.phases = []
        self.interrupted = False
        assert self.initial >= plan['entry_bytes'], 'free-space entry gate failed'
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, self._on_signal)

    def _on_signal(self, _sig, _frame):
        self.interrupted = True

    @staticmethod
    def _group_exists(pgid: int) -> bool:
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False

    def run(self, label: str, args: list[str], cwd: Path, env: dict[str, str]) -> str:
        row = {'phase': label, 'start_elapsed': time.monotonic() - self.started}
        log_path = self.out / f'{self.prefix}-{label}.log'
        proc = None
        phase_limit = self.plan.get('phase_seconds', self.plan['seconds'])
        try:
            with log_path.open('xb') as log:
                proc = subprocess.Popen(
                    args, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True
                )
                row['process_group'] = proc.pid
                while proc.poll() is None:
                    free = shutil.disk_usage(self.out).free
                    elapsed = time.monotonic() - self.started
                    self.minimum = min(self.minimum, free)
                    if self.interrupted:
                        raise RuntimeError('interrupted')
                    if elapsed >= self.plan['seconds']:
                        raise RuntimeError('source gate time limit')
                    if elapsed - row['start_elapsed'] >= phase_limit:
                        raise RuntimeError(f'{label} phase time limit')
                    if free < self.plan['floor_bytes']:
                        raise RuntimeError('protected free-space floor reached')
                    if self.initial - free > self.plan['max_global_loss_bytes']:
                        raise RuntimeError('maximum global free-space loss exceeded')
                    time.sleep(0.2)
        finally:
            if proc is not None:
                for sig, grace in ((signal.SIGTERM, 5), (signal.SIGKILL, 2)):
                    proc.poll()
                    if not self._group_exists(proc.pid):
                        break
                    try:
                        os.killpg(proc.pid, sig)
                    except ProcessLookupError:
                        break
                    deadline = time.monotonic() + grace
                    while self._group_exists(proc.pid) and time.monotonic() < deadline:
                        proc.poll()
                        time.sleep(0.05)
                proc.wait(timeout=2)
                row['exit_code'] = proc.returncode
                row['process_group_reaped'] = not self._group_exists(proc.pid)
            row['end_elapsed'] = time.monotonic() - self.started
            self.phases.append(row)
        assert row.get('exit_code') == 0 and row.get('process_group_reaped'), f'{label} failed (inspect {log_path})'
        return log_path.read_text()


def publisher_env(helpers: Path) -> dict[str, str]:
    env = dict(os.environ)
    env['PATH'] = str(helpers) + os.pathsep + env.get('PATH', '')
    env['HTREE_PREFER_LOCAL_DAEMON'] = '0'
    env['HTREE_LOCAL_DAEMON_ONLY'] = '0'
    env['NOSTR_PREFER_LOCAL'] = '0'
    return env


def cold_env(helpers: Path, config_dir: Path, data_dir: Path) -> dict[str, str]:
    env = {
        k: v for k, v in os.environ.items()
        if not k.startswith('GIT_') and not k.startswith('HTREE_') and k != 'NOSTR_RELAYS'
    }
    env.update(
        PATH=str(helpers) + os.pathsep + env.get('PATH', ''),
        HTREE_CONFIG_DIR=str(config_dir),
        HTREE_DATA_DIR=str(data_dir),
        HTREE_PREFER_LOCAL_DAEMON='0',
        HTREE_LOCAL_DAEMON_ONLY='0',
        NOSTR_PREFER_LOCAL='0',
        GIT_CONFIG_NOSYSTEM='1',
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_NO_REPLACE_OBJECTS='1',
        GIT_TERMINAL_PROMPT='0',
    )
    return env


def cmd_publish(plan: dict) -> int:
    out = Path(plan['output']).resolve()
    out.mkdir(parents=True, exist_ok=True)
    receipt_path = out / 'source-publish.json'
    assert not receipt_path.exists(), 'Inspect prior source-publish.json before retry'

    root = Path(plan['root']).resolve()
    inputs = json.loads(Path(plan['inputs']).read_text())
    helpers = Path(plan['helpers']).resolve()
    helper_sha = inputs['git_remote_htree']['sha256']
    url = plan['source_url']
    assert url.startswith('htree://npub') and url.endswith('/fips')
    ref = 'refs/tags/haps-source/' + plan['head']

    runner = Runner(out, 'source-publish', plan)
    env = publisher_env(helpers)
    receipt = {
        'passed': False,
        'mode': 'publish',
        'source_url': url,
        'immutable_ref': ref,
        'head': plan['head'],
        'helper_sha256': helper_sha,
    }
    try:
        verify_helper(helpers, helper_sha)
        head_tree = check_clean_head(root, plan['head'])
        receipt['head_tree'] = head_tree

        explicit, _ = parse_refs(runner.run('explicit-before', ['git', 'ls-remote', '--', url], root, env))
        assert explicit, 'existing public repository returned no refs'
        alias_url = plan.get('alias_url')
        if alias_url:
            alias, _ = parse_refs(runner.run('alias-before', ['git', 'ls-remote', '--', alias_url], root, env))
            assert alias == explicit, 'self alias does not match pinned existing public owner'
        assert ref not in explicit or explicit[ref] == plan['head'], 'immutable source ref already differs'

        runner.run(
            'push',
            ['git', '-c', 'push.followTags=false', 'push', '--', url, f"{plan['head']}:{ref}"],
            root,
            env,
        )
        after, _ = parse_refs(runner.run('after', ['git', 'ls-remote', '--', url], root, env))
        assert after.get(ref) == plan['head'], 'remote immutable ref mismatch'
        assert all(after.get(k) == v for k, v in explicit.items()), 'retained remote refs changed'
        receipt.update(passed=True, refs_before=explicit, refs_after=after)
    except BaseException as error:
        receipt['error'] = str(error)
    finally:
        receipt.update(
            initial_free_bytes=runner.initial,
            minimum_free_bytes=runner.minimum,
            final_free_bytes=shutil.disk_usage(out).free,
            seconds=time.monotonic() - runner.started,
            phases=runner.phases,
        )
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
        print(json.dumps({k: receipt.get(k) for k in ('passed', 'error', 'head', 'immutable_ref', 'seconds')}))
    return 0 if receipt['passed'] else 1


def cmd_verify_cold(plan: dict) -> int:
    out = Path(plan['output']).resolve()
    out.mkdir(parents=True, exist_ok=True)
    receipt_path = out / 'verify-signed-receipt.json'
    assert not receipt_path.exists(), 'Inspect prior verify-signed-receipt.json before retry'

    group = check_cgroup_v2()
    inputs = json.loads(Path(plan['inputs']).read_text())
    helpers = Path(plan['helpers']).resolve()
    helper_sha = inputs['linux_git_remote_htree']['sha256']
    url = plan['source_url']
    assert url.startswith('htree://npub') and url.endswith('/fips')
    ref = 'refs/tags/haps-source/' + plan['head']

    publish_proof_path = Path(plan['publish_proof']).resolve()
    assert sha256_file(publish_proof_path) == plan['publish_proof_sha256'], 'publish_proof digest mismatch'
    publish_proof = json.loads(publish_proof_path.read_text())
    assert publish_proof['passed'] and publish_proof['head'] == plan['head']
    assert publish_proof['source_url'] == url and publish_proof['immutable_ref'] == ref
    expected_tree = publish_proof['head_tree']
    refs_before = publish_proof['refs_before']

    runner = Runner(out, 'source-cold', plan)
    work_root = Path(plan.get('work_dir', out)).resolve()
    work_root.mkdir(parents=True, exist_ok=True)
    temp = Path(tempfile.mkdtemp(prefix='fips-cold-verify-', dir=work_root))
    receipt = {
        'passed': False,
        'mode': 'verify-cold',
        'source_url': url,
        'immutable_ref': ref,
        'head': plan['head'],
        'head_tree': expected_tree,
        'helper_sha256': helper_sha,
        'nonshallow': False,
        'verified_objects': 0,
        'publisher_cache_or_daemon_used_for_readback': False,
        'fsck_full_strict': False,
        'preserved_preexisting_refs': False,
    }
    try:
        verify_helper(helpers, helper_sha)
        cfg_dir = temp / 'config'
        data_dir = temp / 'data'
        cfg_dir.mkdir(mode=0o700)
        data_dir.mkdir(mode=0o700)
        relays = plan.get('relays', DEFAULT_RELAYS)
        blossom_read = plan.get('blossom_read_servers', DEFAULT_BLOSSOM_READ_SERVERS)
        (cfg_dir / 'config.toml').write_text(
            '[nostr]\n'
            f'relays = {json.dumps(relays)}\n\n'
            '[blossom]\n'
            'servers = []\n'
            f'read_servers = {json.dumps(blossom_read)}\n'
            'write_servers = []\n'
        )
        env = cold_env(helpers, cfg_dir, data_dir)
        mirror = temp / 'mirror.git'
        runner.run(
            'clone',
            ['git', '-c', 'protocol.ext.allow=never', 'clone', '--mirror', '--no-local', '--', url, str(mirror)],
            temp,
            env,
        )
        git_cmd = ['git', '-c', 'protocol.ext.allow=never', '-C', str(mirror)]
        assert runner.run('shallow', [*git_cmd, 'rev-parse', '--is-shallow-repository'], temp, env).strip() == 'false'
        assert not (mirror / 'objects/info/alternates').exists(), 'unexpected Git alternates'
        actual_commit = runner.run('commit', [*git_cmd, 'rev-parse', '--verify', f'{ref}^{{commit}}'], temp, env).strip()
        assert actual_commit == plan['head'], f'cold commit mismatch: {actual_commit}'
        actual_tree = runner.run('tree', [*git_cmd, 'rev-parse', '--verify', f'{ref}^{{tree}}'], temp, env).strip()
        assert actual_tree == expected_tree, f'cold tree mismatch: {actual_tree}'

        cloned_refs, _ = parse_refs(runner.run('show-ref', [*git_cmd, 'show-ref', '--head'], temp, env))
        assert cloned_refs.get(ref) == plan['head'], 'missing immutable ref in cold mirror'
        for k, v in refs_before.items():
            if k == 'HEAD':
                continue
            assert cloned_refs.get(k) == v, f'preexisting ref changed in cold mirror: {k}'

        runner.run('fsck', [*git_cmd, 'fsck', '--full', '--strict'], temp, env)
        objects = runner.run('objects', [*git_cmd, 'rev-list', '--objects', '--missing=error', '--all', '--'], temp, env)
        verified_objects = len(objects.splitlines())
        assert verified_objects > 0

        receipt.update(
            passed=True,
            nonshallow=True,
            verified_objects=verified_objects,
            fsck_full_strict=True,
            preserved_preexisting_refs=True,
        )
    except BaseException as error:
        receipt['error'] = str(error)
    finally:
        if receipt['passed']:
            shutil.rmtree(temp)
            receipt['temporary_readback_removed'] = True
        else:
            receipt['temporary_readback_removed'] = False
            receipt['retained_failure_directory'] = str(temp)
        receipt.update(
            peak_memory_bytes=int((group / 'memory.peak').read_text()),
            initial_free_bytes=runner.initial,
            minimum_free_bytes=runner.minimum,
            final_free_bytes=shutil.disk_usage(out).free,
            seconds=time.monotonic() - runner.started,
            phases=runner.phases,
        )
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
        print(json.dumps({
            k: receipt.get(k)
            for k in ('passed', 'error', 'verified_objects', 'fsck_full_strict', 'peak_memory_bytes', 'seconds')
        }))
    return 0 if receipt['passed'] else 1


def cmd_publish_refs(plan: dict) -> int:
    out = Path(plan['output']).resolve()
    out.mkdir(parents=True, exist_ok=True)
    receipt_path = out / 'publish-refs.json'
    assert not receipt_path.exists(), 'Inspect prior publish-refs.json before retry'

    root = Path(plan['root']).resolve()
    inputs = json.loads(Path(plan['inputs']).read_text())
    helpers = Path(plan['helpers']).resolve()
    helper_sha = inputs['git_remote_htree']['sha256']
    url = plan['source_url']
    assert url.startswith('htree://npub') and url.endswith('/fips')
    head = plan['head']
    release_branch = plan['release_branch']
    default_branch = plan.get('default_branch', 'master')
    tags = list(plan['tags'])
    assert tags, 'at least one release tag is required'

    runner = Runner(out, 'publish-refs', plan)
    env = publisher_env(helpers)
    receipt = {
        'passed': False,
        'mode': 'publish-refs',
        'source_url': url,
        'head': head,
        'release_branch': release_branch,
        'default_branch': default_branch,
        'tags': tags,
        'helper_sha256': helper_sha,
    }
    try:
        verify_helper(helpers, helper_sha)
        check_clean_head(root, head)

        for upload_path in plan['upload_receipts']:
            data = json.loads(Path(upload_path).read_text())
            assert data.get('passed') and data.get('registry_byte_equal') and data.get('head') == head, upload_path

        local_branch = subprocess.check_output(
            ['git', 'rev-parse', f'refs/heads/{release_branch}'], cwd=root, text=True, timeout=15
        ).strip()
        assert local_branch == head, f'release branch {release_branch} does not point to {head}'

        tag_oids = {}
        for tag in tags:
            kind = subprocess.check_output(['git', 'cat-file', '-t', f'refs/tags/{tag}'], cwd=root, text=True, timeout=15).strip()
            assert kind == 'tag', f'{tag} must be an annotated tag'
            target = subprocess.check_output(['git', 'rev-parse', f'refs/tags/{tag}^{{commit}}'], cwd=root, text=True, timeout=15).strip()
            assert target == head, f'tag {tag} points to {target} != {head}'
            tag_oids[tag] = subprocess.check_output(['git', 'rev-parse', f'refs/tags/{tag}'], cwd=root, text=True, timeout=15).strip()

        # Push release branch and tags FIRST; push default branch LAST so git-remote-htree sets HEAD to default_branch.
        first_specs = [f'{head}:refs/heads/{release_branch}', *[f'refs/tags/{tag}:refs/tags/{tag}' for tag in tags]]
        runner.run('push-release', ['git', '-c', 'push.followTags=false', 'push', '--', url, *first_specs], root, env)
        runner.run(
            'push-default',
            ['git', '-c', 'push.followTags=false', 'push', '--', url, f'{head}:refs/heads/{default_branch}'],
            root,
            env,
        )

        refs, symref = parse_refs(runner.run('verify-symref', ['git', 'ls-remote', '--symref', '--', url], root, env))
        assert symref == f'refs/heads/{default_branch}', f'unexpected remote HEAD symref: {symref}'
        assert refs.get('HEAD') == head, 'remote HEAD commit mismatch'
        assert refs.get(f'refs/heads/{default_branch}') == head, 'remote default branch mismatch'
        assert refs.get(f'refs/heads/{release_branch}') == head, 'remote release branch mismatch'
        assert refs.get(f'refs/tags/haps-source/{head}') == head, 'immutable source tag missing'
        for tag, oid in tag_oids.items():
            assert refs.get(f'refs/tags/{tag}') == oid, f'remote tag {tag} mismatch'
        receipt.update(passed=True, remote_symref=symref, tag_oids=tag_oids)
    except BaseException as error:
        receipt['error'] = str(error)
    finally:
        receipt.update(
            initial_free_bytes=runner.initial,
            minimum_free_bytes=runner.minimum,
            final_free_bytes=shutil.disk_usage(out).free,
            seconds=time.monotonic() - runner.started,
            phases=runner.phases,
        )
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
        print(json.dumps({k: receipt.get(k) for k in ('passed', 'error', 'remote_symref', 'seconds')}))
    return 0 if receipt['passed'] else 1


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ('publish', 'verify-cold', 'publish-refs'):
        print('Usage: source-gate.py {publish|verify-cold|publish-refs} <plan.json>', file=sys.stderr)
        return 2
    plan = json.loads(Path(sys.argv[2]).read_text())
    mode = sys.argv[1]
    if mode == 'publish':
        return cmd_publish(plan)
    if mode == 'verify-cold':
        return cmd_verify_cold(plan)
    return cmd_publish_refs(plan)


if __name__ == '__main__':
    sys.exit(main())
