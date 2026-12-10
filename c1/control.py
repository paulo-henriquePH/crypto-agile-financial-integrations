"""Durable, fail-closed control plane for S4-02; never reads a financial request.

The probe is a trusted local integration adapter, not an assertion supplied by
the candidate or a peer's message. It must install public keys and demonstrate
sign/verify and the requested TLS group at each peer before returning True.
"""
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .policy import LINKS, PARTICIPANTS, wire_policy
from .runtime import ECDSA, ML_DSA, require
from .security import Direction, registry, utc


def stamp(value):
    require(isinstance(value, datetime) and value.tzinfo is not None, 'security clock')
    return value.astimezone(UTC).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _valid(candidate, keys, *, initial=False):
    """Exact local policy schema; never accept a private key or a peer-selected scope."""
    require(isinstance(candidate, dict) and set(candidate) ==
            {'integrationId', 'version', 'previousVersion', 'directions',
             'activateAt', 'acceptPreviousUntil', 'clockSkewSeconds',
             'maxMessageAgeSeconds'}, 'candidate fields')
    link, version, prev = candidate['integrationId'], candidate['version'], candidate['previousVersion']
    require(link in LINKS and type(version) is int and type(prev) is int
            and ((version, prev) == (1, 0) if initial else
                 version > 1 and prev > 0 and version > prev), 'version/integration')
    require(type(candidate['clockSkewSeconds']) is int and 0 <= candidate['clockSkewSeconds'] <= 5
            and type(candidate['maxMessageAgeSeconds']) is int
            and 0 < candidate['maxMessageAgeSeconds'] <= 120, 'validity limits')
    a, u = utc(candidate['activateAt']), utc(candidate['acceptPreviousUntil'])
    require(a < u, 'window')
    directions = candidate['directions']
    require(isinstance(directions, dict) and set(directions) == {'request', 'response'}, 'directions')
    for name, d in directions.items():
        require(isinstance(d, dict) and set(d) ==
                {'senderId', 'recipientId', 'wireProfile', 'tlsGroup', 'signingKeyIds',
                 'trustedKeyIds', 'scopes'}, 'direction fields')
        client = LINKS[link][0]
        sender, recipient = ((PARTICIPANTS[client], PARTICIPANTS[link]) if name == 'request'
                             else (PARTICIPANTS[link], PARTICIPANTS[client]))
        require((d['senderId'], d['recipientId']) == (sender, recipient), 'direction identity')
        wire, profile = wire_policy(link, d['wireProfile'])
        require(d['tlsGroup'] in ('X25519', 'X25519MLKEM768'), 'TLS group')
        require(d['scopes'] == [['GESTORA-ALFA', 'FUNDO-ALFA']], 'scope')
        algs = {'ECDSA': (ECDSA,), 'ML_DSA': (ML_DSA,), 'DUAL': (ECDSA, ML_DSA)}[profile]
        signing, trusted = d['signingKeyIds'], d['trustedKeyIds']
        require(isinstance(signing, list) and isinstance(trusted, list)
                and len(signing) == len(trusted) == len(algs)
                and len(set(signing)) == len(signing) and len(set(trusted)) == len(trusted),
                'signer count')
        for alg, kid, trusted_id in zip(algs, signing, trusted):
            require(kid == trusted_id and kid in keys
                    and (keys[kid].sender, keys[kid].algorithm, keys[kid].state,
                         keys[kid].usage) == (sender, alg, 'ACTIVE', 'MESSAGE'), 'signing key')
    require(directions['request']['tlsGroup'] == directions['response']['tlsGroup'], 'link TLS group')


@dataclass(frozen=True)
class Decision:
    emission: Direction
    accepted: tuple[Direction, ...]
    keys: dict
    state: str
    activate_at: datetime | None
    previous_until: datetime | None
    skew_seconds: int
    max_age_seconds: int

    emission_until: datetime | None = None

    def accepts_previous(self, *, issued_at, now, admitted_at, expires_at, revoked=False):
        """U exclusive, no new old admissions, and no extension by clock skew."""
        a, u = self.activate_at, self.previous_until
        if a is not None and self.state in ('ACTIVE', 'PREVIOUS_CLOSED'):
            now = max(now, a)  # a regressed clock cannot undo activation
        return (not revoked and self.state == 'ACTIVE' and a is not None and u is not None
                and admitted_at is not None and admitted_at < a and now < u
                and issued_at < a + timedelta(seconds=self.skew_seconds)
                and timedelta() < expires_at - issued_at <= timedelta(seconds=self.max_age_seconds)
                and issued_at <= now + timedelta(seconds=self.skew_seconds)
                and expires_at >= now - timedelta(seconds=self.skew_seconds))


class Control:
    def __init__(self, db, *, actor, token, clock=lambda: datetime.now(UTC), probe=None,
                 bilateral_probe=None,
                 placeholders='?'):
        self.db, self.actor, self.clock, self.probe = db, actor, clock, probe
        self.bilateral_probe = bilateral_probe
        require(probe is None or bilateral_probe is None, 'ambiguous capability probe')
        require(placeholders in ('?', '%s'), 'SQL placeholders')
        self.placeholder = placeholders
        # Authentication is checked per command, not cached in a service boundary.
        self.token = token

    def _sql(self, sql, args=()):
        return self.db.execute(sql.replace('?', self.placeholder), args)

    def _authorize(self, command, link='', version=None):
        row = self._sql('SELECT salt, token_hash, enabled FROM control_operators WHERE actor=?',
                        (self.actor,)).fetchone()
        valid = bool(row and row[2] and isinstance(self.token, str)
                     and hmac.compare_digest(
                         hashlib.scrypt(self.token.encode(), salt=bytes.fromhex(row[0]),
                                        n=16384, r=8, p=1).hex(), row[1]))
        if not valid:
            self._audit(command, link, version, 'DENIED')
            self.db.commit()
            raise PermissionError('operator authentication')

    def _audit(self, command, link, version, result, detail=''):
        self._sql('INSERT INTO control_audit (at_utc, actor, command, integration_id, version, result, detail) '
                  'VALUES (?,?,?,?,?,?,?)',
                  (stamp(self.clock()), self.actor, command, link, version, result, detail))

    def _run(self, command, link, version, action, detail=''):
        self._authorize(command, link, version)
        try:
            result = action()
            self._audit(command, link, version, 'OK', detail)
            self.db.commit()
            return result
        except Exception as exc:
            self.db.rollback()
            self._audit(command, link, version, 'REJECTED',
                        detail + ':' + type(exc).__name__ if detail else type(exc).__name__)
            self.db.commit()
            raise

    def register_key(self, record):
        def action():
            require(isinstance(record, dict) and set(record) ==
                    {'keyId', 'senderId', 'algorithm', 'usage', 'state',
                     'notBefore', 'notAfter', 'public'}, 'public key fields')
            key = registry([record])[record['keyId']]
            require(key.state == 'ACTIVE', 'new key state')
            require(self._sql('SELECT 1 FROM control_keys WHERE key_id=? OR spki=?',
                              (record['keyId'], record['public'])).fetchone() is None, 'duplicate key')
            self._sql('INSERT INTO control_keys (key_id, spki, record, state) VALUES (?,?,?,?)',
                      (record['keyId'], record['public'], json.dumps(record, sort_keys=True), 'ACTIVE'))
        return self._run('register_key', '', None, action, record.get('keyId', ''))

    def revoke(self, kid):
        def action():
            require(self._sql('UPDATE control_keys SET state=? WHERE key_id=? AND state<>?',
                              ('REVOKED', kid, 'REVOKED')).rowcount == 1, 'unknown/revoked key')
        return self._run('revoke', '', None, action, kid)

    def _keys(self):
        rows = [dict(json.loads(row[0]), state=row[1])
                for row in self._sql('SELECT record, state FROM control_keys').fetchall()]
        return registry(rows)

    def install_initial(self, candidate):
        """One-time offline import of the existing v1 policy, never a rollback."""
        link = candidate.get('integrationId', '')
        def action():
            _valid(candidate, self._keys(), initial=True)
            require(self._sql('SELECT 1 FROM control_policies WHERE integration_id=?',
                              (link,)).fetchone() is None, 'existing policy')
            self._sql('INSERT INTO control_policies (integration_id, version, previous_version, '
                      'document, digest, state) VALUES (?,?,?,?,?,?)',
                      (link, 1, 0, json.dumps(candidate, sort_keys=True),
                       _digest(candidate), 'ACTIVE'))
        return self._run('install_initial', link, 1, action)

    def prepare(self, candidate):
        link, version = candidate.get('integrationId', ''), candidate.get('version')
        def action():
            keys = self._keys()
            _valid(candidate, keys)
            require(self.probe is not None or self.bilateral_probe is not None,
                    'trusted bilateral probe unavailable')
            latest = self._sql('SELECT version, state FROM control_policies WHERE integration_id=? '
                               'ORDER BY version DESC LIMIT 1', (link,)).fetchone()
            require(latest is not None and latest[0] == candidate['previousVersion']
                    and latest[1] not in ('PREPARED', 'SCHEDULED')
                    and version == latest[0] + 1, 'monotonic version')
            now = self.clock()
            require(utc(candidate['activateAt']) > now, 'activation lead time')
            digest = _digest(candidate)
            if self.bilateral_probe is not None:
                # A dedicated mTLS exchange proves both directions on the same
                # candidate. The adapter is trusted local code, not CLI input.
                require(self.bilateral_probe(candidate, keys) == digest, 'bilateral capability/ACK')
            require(_digest(candidate) == digest and self.clock() < utc(candidate['activateAt']),
                    'candidate changed or activation expired during probe')
            acks = []
            for peer in (PARTICIPANTS[LINKS[link][0]], PARTICIPANTS[link]):
                for direction in ('request', 'response'):
                    if self.probe is not None:
                        require(self.probe(peer, direction, candidate, keys) is True,
                                'peer capability/ACK')
                    acks.append((link, version, peer, direction, digest, stamp(self.clock())))
            require(_digest(candidate) == digest and self.clock() < utc(candidate['activateAt']),
                    'candidate changed or activation expired during probe')
            self._sql('INSERT INTO control_policies (integration_id, version, previous_version, '
                      'document, digest, state) VALUES (?,?,?,?,?,?)',
                      (link, version, candidate['previousVersion'],
                       json.dumps(candidate, sort_keys=True), digest, 'PREPARED'))
            for ack in acks:
                self._sql('INSERT INTO control_acks '
                          '(integration_id, version, peer, direction, digest, at_utc) '
                          'VALUES (?,?,?,?,?,?)', ack)
        return self._run('prepare', link, version, action)

    def schedule(self, link, version):
        def action():
            row = self._sql('SELECT document, digest, state FROM control_policies '
                            'WHERE integration_id=? AND version=?', (link, version)).fetchone()
            require(row and row[2] == 'PREPARED', 'not prepared')
            document = json.loads(row[0])
            require(utc(document['activateAt']) > self.clock(), 'activation already due')
            keys = self._keys()
            _valid(document, keys)
            peers = {PARTICIPANTS[LINKS[link][0]], PARTICIPANTS[link]}
            acks = self._sql('SELECT peer, direction, digest FROM control_acks '
                             'WHERE integration_id=? AND version=?', (link, version)).fetchall()
            require(set(acks) == {(p, d, row[1]) for p in peers for d in ('request', 'response')},
                    'missing bilateral ACK')
            self._sql('UPDATE control_policies SET state=? WHERE integration_id=? AND version=?',
                      ('SCHEDULED', link, version))
        return self._run('schedule', link, version, action)

    def resolve(self, link, direction, identity, *, now=None):
        """Recompute on each use, including revocation; never trust a wire version."""
        self._authorize('resolve', link)
        require(link in LINKS and direction in ('request', 'response'), 'link/direction')
        now = now or self.clock()
        rows = self._sql('SELECT version, document, state FROM control_policies '
                         'WHERE integration_id=? ORDER BY version', (link,)).fetchall()
        require(rows, 'unprovisioned policy')
        current = rows[0]
        for row in rows[1:]:
            doc = json.loads(row[1])
            if row[2] in ('ACTIVE', 'PREVIOUS_CLOSED') or (
                    row[2] == 'SCHEDULED' and now >= utc(doc['activateAt'])):
                current = row
        if current != rows[0]:
            current_doc = json.loads(current[1])
            # A persisted transition is irreversible even if the wall clock moves
            # backwards after activation or after the previous window closes.
            if current[2] in ('ACTIVE', 'PREVIOUS_CLOSED'):
                now = max(now, utc(current_doc['activateAt']))
            target = ('PREVIOUS_CLOSED' if current[2] == 'PREVIOUS_CLOSED'
                       or now >= utc(current_doc['acceptPreviousUntil']) else 'ACTIVE')
            if current[2] != target:
                steps = (('ACTIVE', target) if current[2] == 'SCHEDULED'
                         and target == 'PREVIOUS_CLOSED' else (target,))
                for step in steps:
                    self._sql('UPDATE control_policies SET state=? WHERE integration_id=? AND version=?',
                              (step, link, current[0]))
                    self._audit('advance', link, current[0], 'OK', step)
                self.db.commit()
        state = target if current != rows[0] else current[2]
        emission_until = min(
            (utc(json.loads(row[1])['activateAt']) for row in rows
             if row[0] > current[0] and row[2] == 'SCHEDULED'),
            default=None,
        )
        return decision_from_rows(link, direction, identity, now, rows, current, state, self._keys(),
                                  emission_until=emission_until)

    def resume(self, link, attempt_id, resume_adapter=None):
        """Queue an audited operator request, not a financial state transition."""
        def action():
            require(link in ('custodian', 'administrator') and
                    isinstance(attempt_id, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', attempt_id),
                    'resume scope or attempt identifier')
            if resume_adapter is not None:
                require(resume_adapter(link, attempt_id) is True, 'delivery not resumed')
            else:
                self._sql('INSERT INTO control_resume_requests '
                          '(integration_id, attempt_id, actor, requested_at) VALUES (?,?,?,?)',
                          (link, attempt_id, self.actor, stamp(self.clock())))
        return self._run('resume', link, None, action, attempt_id)


def decision_from_rows(link, direction, identity, now, rows, current, state, keys, *, emission_until=None):
    doc = json.loads(current[1])
    require(identity == doc['directions'][direction]['senderId'], 'authenticated integration identity')
    def build(item):
        d = item['directions'][direction]
        wire, profile = wire_policy(link, d['wireProfile'])
        sender_role = LINKS[link][0] if direction == 'request' else link
        recipient_role = link if direction == 'request' else LINKS[link][0]
        return Direction(d['senderId'], d['recipientId'], sender_role + '.cafi.test',
                         recipient_role + '.cafi.test', 'LAB', frozenset(d['trustedKeyIds']),
                         d['signingKeyIds'][0], frozenset(LINKS[link][1:]),
                         frozenset(map(tuple, d['scopes'])), wire, profile,
                         d['signingKeyIds'][-1] if profile in ('ML_DSA', 'DUAL') else None,
                         item['version'], d['tlsGroup'], item['maxMessageAgeSeconds'], item['clockSkewSeconds'])
    emission = build(doc)
    # A revoked emission key blocks traffic, rather than falling back.
    require(all(keys[kid].state == 'ACTIVE' for kid in doc['directions'][direction]['signingKeyIds']),
            'revoked emission key')
    previous = ()
    a = u = None
    if current[0] != 1:
        a, u = utc(doc['activateAt']), utc(doc['acceptPreviousUntil'])
        old = next((json.loads(r[1]) for r in rows if r[0] == doc['previousVersion']), None)
        require(old is not None, 'missing predecessor')
        if state != 'PREVIOUS_CLOSED' and now < u:
            previous = (build(old),)
            from dataclasses import replace
            # Retired signing keys are verification-only in this snapshot.
            retired = set(old['directions'][direction]['signingKeyIds']) - set(
                doc['directions'][direction]['signingKeyIds'])
            keys = {kid: replace(key, state='VERIFY_ONLY') if kid in retired
                    and key.state == 'ACTIVE' else key for kid, key in keys.items()}
    return Decision(emission, (emission,) + previous, keys, state, a, u,
                    doc['clockSkewSeconds'], doc['maxMessageAgeSeconds'], emission_until)
