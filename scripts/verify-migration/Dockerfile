FROM cafi-platform:migration
COPY scripts/verify-migration/requirements.txt /opt/migration/requirements.txt
RUN python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r /opt/migration/requirements.txt
COPY scripts/verify-migration/peer.py /repo/peer.py
