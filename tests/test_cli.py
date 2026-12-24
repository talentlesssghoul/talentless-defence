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
