import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / '.github/build-test-openssh.sh'


class OpenSshBuildTests(unittest.TestCase):
    def run_until_download(self, path, root):
        binary = root / 'bin'
        binary.mkdir()
        curl = binary / 'curl'
        curl.write_text('#!/bin/sh\nprintf called > "$TEST_CURL_RECORD"\nexit 77\n')
        curl.chmod(0o700)
        return subprocess.run(['/bin/bash', str(SCRIPT), str(path)], capture_output=True,
            env=dict(os.environ, PATH=str(binary) + ':/usr/bin:/bin',
                     TEST_CURL_RECORD=str(root / 'download-called')))

    def test_symlink_build_directory_is_rejected_before_download(self):
        with tempfile.TemporaryDirectory(prefix='portal-build-test-') as directory:
            root = Path(directory)
            target = root / 'target'
            target.mkdir()
            link = root / 'linked-build'
            link.symlink_to(target, target_is_directory=True)
            result = self.run_until_download(link, root)
            self.assertEqual(result.returncode, 1)
            self.assertFalse((root / 'download-called').exists())

    def test_download_and_build_directory_are_private_under_a_shared_umask(self):
        with tempfile.TemporaryDirectory(prefix='portal-build-test-') as directory:
            root = Path(directory)
            build = root / 'build'
            previous = os.umask(0o002)
            try:
                result = self.run_until_download(build, root)
            finally:
                os.umask(previous)
            self.assertEqual(result.returncode, 77)
            self.assertEqual(stat.S_IMODE(build.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((root / 'download-called').stat().st_mode), 0o600)
