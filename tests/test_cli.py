import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class Cli(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run([sys.executable, '-B', '-m', 'defence', *args],
                              capture_output=True, text=True, timeout=5)

    def test_demo(self):
        result = self.invoke('demo')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)['risk_high'], 1)

    def test_local_only(self):
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / 'api.log'
            args = ['--cache', temp, 'observe', log, '--end', '1200']
            self.assertEqual(self.invoke(*args).returncode, 1)
            log.write_text('1970-01-01T00:10:00Z 8.0.0.1 GET /api/private 200 5\n')
            result = self.invoke(*args)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)['requests'], 1)
            self.assertNotIn('8.0.0.1', result.stdout)
            self.assertNotIn('private', result.stdout)
            log.write_text('invalid private row\n')
            result = self.invoke(*args)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn('private', result.stdout + result.stderr)
            self.assertNotIn('risk_high', json.loads(result.stdout))

    def test_require_traffic_distinguishes_an_empty_window_from_a_quiet_one(self):
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / 'example.log'
            args = ['--cache', temp, 'observe', log, '--end', '1200']
            for line in (
                '',
                '1970-01-01T00:09:59Z 8.0.0.1 GET /api/old 200 1\n',
                '1970-01-01T00:20:00Z 8.0.0.1 GET /api/next 200 1\n',
                '1970-01-01T00:11:00Z 8.0.0.1 GET /other/path 200 1\n',
                '1970-01-01T00:11:00Z 127.0.0.1 GET /api/private 200 1\n',
            ):
                with self.subTest(line=line):
                    log.write_text(line)
                    default = self.invoke(*args)
                    self.assertEqual(default.returncode, 0)
                    self.assertEqual(json.loads(default.stdout)['risk_high'], 0)
                    strict = self.invoke(*args, '--require-traffic')
                    self.assertEqual(strict.returncode, 2)
                    self.assertEqual(strict.stderr, '')
                    report = json.loads(strict.stdout)
                    self.assertEqual(report['traffic_missing'], 1)
                    self.assertEqual(report['risk_incomplete'], 1)
                    self.assertNotIn('risk_high', report)
                    self.assertNotIn('8.0.0.1', strict.stdout)
                    self.assertNotIn('/api/', strict.stdout)
            log.write_text('1970-01-01T00:10:00Z 8.0.0.1 GET /api/ok 200 1\n')
            strict = self.invoke(*args, '--require-traffic')
            self.assertEqual(strict.returncode, 0)
            self.assertEqual(json.loads(strict.stdout), json.loads(self.invoke(*args).stdout))
            self.assertNotIn('traffic_missing', json.loads(strict.stdout))

    def test_require_traffic_keeps_invalid_rows_visible(self):
        with tempfile.TemporaryDirectory() as temp:
            log = Path(temp) / 'example.log'
            args = ['--cache', temp, 'observe', log, '--end', '1200', '--require-traffic']
            log.write_text('bad row\n1970-01-01T00:10:00Z 8.0.0.1 GET /api/ok 200 1\n')
            result = self.invoke(*args)
            self.assertEqual(result.returncode, 2)
            report = json.loads(result.stdout)
            self.assertEqual(report['invalid'], 1)
            self.assertEqual(report['requests'], 1)
            self.assertNotIn('traffic_missing', report)
            self.assertNotIn('risk_high', report)
