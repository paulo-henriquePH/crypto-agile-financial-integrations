"""One matrix CLI process. Touch order data and credentials only after the host offers work."""
import json
import signal
import sys


def main():
    # A dead attachment must not orphan an interpreter in the resident manager.
    signal.alarm(300)
    from tests.platform import activation_manager

    print('READY', flush=True)
    line = sys.stdin.readline()
    if not line:
        return
    timeout, args = json.loads(line)
    signal.setitimer(signal.ITIMER_REAL, timeout)
    sys.argv[1:] = args
    activation_manager.main()


if __name__ == '__main__':
    main()
