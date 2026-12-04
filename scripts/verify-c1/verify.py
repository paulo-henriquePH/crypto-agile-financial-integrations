"""Isolated C1 boundary tests in the pinned transport image; same container as verify.ps1.

Cross-platform (macOS, Linux, Windows) with Python >= 3.10 and Docker Engine Linux amd64.
"""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def main():
    image = subprocess.run(['docker', 'image', 'inspect', 'cafi-transport:s2-03', '--format', '{{.Id}}'],
                           capture_output=True, text=True, check=False)
    if image.returncode:
        sys.stderr.write(image.stderr)
        return image.returncode
    return subprocess.run([
        'docker', 'run', '--rm', '--platform', 'linux/amd64', '--network', 'none', '--read-only',
        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--user', '65534:65534',
        '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=2m,mode=0700,uid=65534,gid=65534',
        '--mount', f'type=bind,source={ROOT},target=/repo,readonly', '-w', '/repo',
        '-e', 'PYTHONPATH=/repo', '-e', 'PYTHONDONTWRITEBYTECODE=1', image.stdout.strip(),
        'python', '-m', 'unittest', 'discover', '-s', 'tests/c1', '-p', 'test_boundary.py', '-v',
    ], check=False).returncode


if __name__ == '__main__':
    raise SystemExit(main())
