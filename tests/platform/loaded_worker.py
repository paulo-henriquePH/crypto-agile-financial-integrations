"""Partition a disposable worker queue by target UUID without changing delivery."""
import os
import sys
from uuid import UUID


def main():
    role = sys.argv.pop(1)
    if role == 'custodian':
        from services.platform import custody_worker as worker
    elif role == 'administrator':
        from services.platform import administrator_worker as worker
    elif role == 'reconciliation':
        from services.platform import reconciliation_worker as worker
    else:
        raise ValueError('unknown test worker')
    from tests.platform.write_witness import install
    from tests.platform.setup_refusal import install_worker
    if role != 'reconciliation':
        install(worker, role)
    install_worker(worker, role)
    if role == 'reconciliation' or not os.environ.get('S4_FOCUS_OPERATION'):
        return worker.main()
    target = UUID(os.environ['S4_FOCUS_OPERATION'])
    focus = '--only-target' in sys.argv
    if focus:
        sys.argv.remove('--only-target')
    ready = worker.store.ready
    worker.store.ready = lambda db, recipient: [row for row in ready(db, recipient) if (row[0] == target) == focus]
    return worker.main()


if __name__ == '__main__':
    raise SystemExit(main())
