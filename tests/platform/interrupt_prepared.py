"""Exit a disposable worker after its journal commit, before its first HTTP write."""
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
import sys

import h11
import rfc8785

from c1.transport import AdmissionLink
from services.platform.administrator_store import unpack_wire


def main(link):
    if link == 'custodian':
        from services.platform.custody_worker import main as worker
        action = 'SUBMIT_INSTRUCTION'
    elif link == 'administrator':
        from services.platform.administrator_worker import main as worker
        action = 'REGISTER_OPERATION'
    else:
        raise ValueError('unexpected test link')

    def interrupt(channel, headers, wire, **kwargs):
        assert not channel.server and channel.active is None and channel.connection_version == 1
        assert isinstance(headers, h11.Request)
        protected, payload = unpack_wire(wire, 'v1', soap=link == 'administrator')
        assert protected['messageType'] == action and protected['policyVersion'] == 1
        print(json.dumps(dict(event='worker-exit-before-http-write', at=datetime.now(UTC).isoformat(),
                              operationId=protected['operationId'], requestId=protected['messageId'],
                              wireHash=sha256(wire).hexdigest(),
                              businessHash=sha256(rfc8785.dumps(payload)).hexdigest())), flush=True)
        os._exit(78)

    AdmissionLink.send = interrupt
    sys.argv[1:] = ['--once']
    worker()
    raise AssertionError('worker never reached the HTTP write')


if __name__ == '__main__':
    main(sys.argv[1])
