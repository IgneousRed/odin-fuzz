#!/usr/bin/env python3
"""Offline vendored-launcher drift and consumer-specific setup contracts."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent


class VendoredLauncherTests(unittest.TestCase):
    def test_vendored_bytes_and_modes_match_lock(self):
        lock_path = SCRIPTS.parent / 'nix-project-dev.lock.json'
        self.assertFalse(lock_path.is_symlink())
        lock = json.loads(lock_path.read_text())
        self.assertEqual(set(lock), {'source', 'version', 'revision', 'sha256'})
        self.assertEqual(lock['source'], 'nix-project-dev')
        self.assertRegex(lock['version'], r'^\d+\.\d+\.\d+$')
        self.assertRegex(lock['revision'], r'^(?:[0-9a-f]{40}|[0-9a-f]{64})$')
        self.assertEqual(set(lock['sha256']), {'scripts/dev', 'scripts/environment-exec.py'})
        self.assertFalse(SCRIPTS.is_symlink())
        for name, expected in lock['sha256'].items():
            with self.subTest(file=name):
                path = SCRIPTS.parent / name
                self.assertFalse(path.is_symlink())
                self.assertTrue(path.is_file())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)
                self.assertRegex(expected, r'^[0-9a-f]{64}$')
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)


class ConsumerSetupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='odin-fuzz-setup-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.project = self.directory / 'source archive # with spaces'
        (self.project / 'scripts').mkdir(parents=True)
        (self.project / 'nix').mkdir()
        (self.project / 'code').mkdir()
        for name in ('dev', 'environment-exec.py', 'retain-nix-environment'):
            shutil.copy2(SCRIPTS / name, self.project / 'scripts' / name)
        (self.project / 'flake.nix').write_text('{ /* fixture only */ }\n')
        (self.project / 'flake.lock').write_text('{"fixture":1}\n')
        (self.project / 'nix/source-files').write_text('code\n')
        self.environment = self.directory / 'immutable environment'
        (self.environment / 'bin').mkdir(parents=True)
        (self.environment / 'share').mkdir()
        (self.environment / 'bin/python3').symlink_to(sys.executable)
        self.manifest = {'schema': 1, 'variables': {'LOCKED_TOOL': '/nix/store/locked tool'},
                         'unset': []}
        self.write_manifest()
        self.tools = self.directory / 'fixture tools'
        self.tools.mkdir()
        self.arguments = self.directory / 'nix arguments'
        self.snapshot = self.directory / 'unused snapshot'
        self.store_arguments = self.directory / 'nix-store arguments'
        (self.tools / 'nix').write_text('''#!/bin/sh
set -eu
printf '%s\n' "$@" > "$TEST_NIX_ARGUMENTS"
if [ "${3:-}" = eval ]; then
    cp -R . "$TEST_NIX_SNAPSHOT"
    exit 0
fi
while [ "$#" -gt 0 ]; do
    if [ "$1" = --out-link ]; then shift; link=$1; fi
    shift
done
ln -sfn "$TEST_NIX_ENVIRONMENT" "$link"
''')
        (self.tools / 'nix-store').write_text('''#!/bin/sh
set -eu
printf '%s\n' "$@" > "$TEST_NIX_STORE_ARGUMENTS"
[ "$1" = --add-root ]
ln -s "$5" "$2"
''')
        for name in ('nix', 'nix-store'):
            (self.tools / name).chmod(0o755)
        self.exported = os.environ | {
            'PATH': str(self.tools) + os.pathsep + '/usr/bin:/bin',
            'TEST_NIX_ARGUMENTS': str(self.arguments),
            'TEST_NIX_SNAPSHOT': str(self.snapshot),
            'TEST_NIX_STORE_ARGUMENTS': str(self.store_arguments),
            'TEST_NIX_ENVIRONMENT': str(self.environment),
        }

    def write_manifest(self):
        (self.environment / 'share/project-environment.json').write_text(json.dumps(self.manifest))

    def launch(self, *arguments):
        return subprocess.run([str(self.project / 'scripts/dev'), *arguments],
                              cwd=self.directory, env=self.exported,
                              text=True, capture_output=True, timeout=10)

    def test_no_command_enters_selected_shell_with_markers_and_stdin(self):
        shell = self.environment / 'bin/locked-shell'
        shell.write_text('#!/bin/sh\nset -eu\nIFS= read -r line\n'
                         'printf "%s\\n" "$PROJECT_ROOT" "$PROJECT_NIX_ENVIRONMENT" "$LOCKED_TOOL" "$line"\n')
        shell.chmod(0o755)
        self.manifest['variables']['SHELL'] = str(shell)
        self.write_manifest()
        for arguments in ((), ('--profile', 'analysis')):
            with self.subTest(arguments=arguments):
                result = subprocess.run([str(self.project / 'scripts/dev'), *arguments],
                    cwd=self.directory, env=self.exported, input='kept stdin\n',
                    text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(),
                    [str(self.project), str(self.environment), '/nix/store/locked tool', 'kept stdin'])

    def test_private_instructions_and_reserved_inputs_fail_before_nix(self):
        for name in ('AGENTS.md', '.private', '.local', '.vendor'):
            with self.subTest(name=name):
                path = self.project / 'code' / name
                if name == 'AGENTS.md':
                    path.write_text('synthetic private instructions\n')
                else:
                    path.mkdir()
                    (path / 'private.txt').write_text('synthetic private input\n')
                result = self.launch('--eval', 'packages.fixture.version', '--raw')
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn('private instructions', result.stderr)
                self.assertFalse(self.arguments.exists())
                self.assertFalse(self.snapshot.exists())
                if path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink()

    def test_new_capture_registers_indirect_root_without_replacing_existing_root(self):
        capture = self.directory / 'new capture'
        capture.mkdir()
        link = capture / 'nix-environment'
        command = [str(self.project / 'scripts/retain-nix-environment'), str(link)]
        environment = self.exported | {'PROJECT_NIX_ENVIRONMENT': str(self.environment)}
        result = subprocess.run(command, env=environment, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(link.resolve(), self.environment)
        self.assertEqual(self.store_arguments.read_text().splitlines(),
                         ['--add-root', str(link), '--indirect', '--realise', str(self.environment)])
        result = subprocess.run(command, env=environment, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(link.resolve(), self.environment)


if __name__ == '__main__':
    unittest.main()
