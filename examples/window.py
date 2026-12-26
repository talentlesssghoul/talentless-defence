"""Compare three synthetic reporting windows without feeds, accounts or a real log."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, 'example.log')
        command = [sys.executable, '-B', '-m', 'defence', '--cache', folder, 'observe',
                   str(path), '--end', '1200', '--require-traffic']
        for name, minute, expected in [('Empty', None, 2), ('Earlier only', 9, 2), ('In window', 10, 0)]:
            # A synthetic address goes through the local filter. No request is sent.
            row = '' if minute is None else f'1970-01-01T00:{minute:02}:00Z 8.0.0.1 GET /api/example 200 1\n'
            path.write_text(row, encoding='ascii')
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=10, check=False)
            if result.returncode != expected:
                raise SystemExit(f'{name} returned {result.returncode}, expected {expected}')
            data = json.loads(result.stdout)
            if data.get('traffic_missing') and 'risk_high' not in data:
                label = 'no eligible rows'
            elif data.get('requests') == 1 and data.get('risk_high') == 0:
                label = 'one request, zero high scores'
            else:
                raise SystemExit('Unexpected report')
            print(f'{name:12}  exit {result.returncode}  {label}')


if __name__ == '__main__':
    main()
