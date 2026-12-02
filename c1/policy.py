"""Local C1 v1 laboratory policy, matching the synthetic participant catalog."""
from .security import Direction
from .runtime import ECDSA, ML_DSA, require

PARTICIPANTS = {
    'manager': 'GESTORA-ALFA', 'platform': 'PLATFORM',
    'custodian': 'CUSTODIANTE-GAMA', 'administrator': 'ADMINISTRADOR-DELTA',
}
LINKS = {
    'platform': ('manager', 'CREATE_OPERATION', 'QUERY_OPERATION'),
    'custodian': ('platform', 'SUBMIT_INSTRUCTION', 'QUERY_INSTRUCTION'),
    'administrator': ('platform', 'REGISTER_OPERATION', 'QUERY_ADMIN_RECORD'),
}


def direction(integration, *, response, signing_key_id, trusted_key_ids, wire='legacy',
              profile='ECDSA', pq_key_id=None):
    client, command, query = LINKS[integration]
    sender, recipient = (integration, client) if response else (client, integration)
    return Direction(PARTICIPANTS[sender], PARTICIPANTS[recipient], sender + '.cafi.test',
                     recipient + '.cafi.test', 'LAB', frozenset(trusted_key_ids), signing_key_id,
                     frozenset((command, query)), frozenset([('GESTORA-ALFA', 'FUNDO-ALFA')]),
                     wire, profile, pq_key_id)


def wire_policy(integration, setting):
    """Only an offline operator selects this setting; never offer fallback."""
    if setting == 'legacy':
        return 'legacy', 'ECDSA'
    if integration == 'administrator':
        if setting == 'wsse-es256':
            return 'wsse', 'ECDSA'
    elif setting in ('jws-es256', 'jws-ml65', 'jws-dual'):
        return 'jws', {'jws-es256': 'ECDSA', 'jws-ml65': 'ML_DSA', 'jws-dual': 'DUAL'}[setting]
    raise ValueError('unsupported format/profile for integration')


def load_static(integration, response, config):
    """Resolve an offline, versioned policy for the authenticated link direction.

    The caller supplies only its locally mounted configuration, not a field from
    the message. A policy cannot import a key or permission from the wire.
    """
    require(isinstance(config, dict) and set(config) == {'integrationId', 'directions', 'keys'},
            'static policy schema')
    require(config['integrationId'] == integration and integration in LINKS, 'integration identity')
    directions = config['directions']
    require(isinstance(directions, dict) and set(directions) == {'request', 'response'},
            'policy directions')
    selected = directions['response' if response else 'request']
    require(isinstance(selected, dict) and set(selected) ==
            {'version', 'tlsGroup', 'wireProfile', 'senderId', 'recipientId', 'environment',
             'actions', 'scopes', 'signingKeyIds', 'trustedKeyIds'}, 'policy fields')
    require(type(selected['version']) is int and selected['version'] == 1, 'policy version')
    require(selected['tlsGroup'] in ('X25519', 'X25519MLKEM768'), 'unsupported static TLS group')
    wire, profile = wire_policy(integration, selected['wireProfile'])
    sender = PARTICIPANTS[integration if response else LINKS[integration][0]]
    recipient = PARTICIPANTS[LINKS[integration][0] if response else integration]
    require((selected['senderId'], selected['recipientId'], selected['environment']) ==
            (sender, recipient, 'LAB'), 'policy identity')
    require(selected['actions'] == list(LINKS[integration][1:]), 'policy actions')
    scopes = selected['scopes']
    require(isinstance(scopes, list) and scopes and all(
        isinstance(s, list) and len(s) == 2 and all(isinstance(v, str) for v in s)
        for s in scopes) and len({tuple(s) for s in scopes}) == len(scopes)
        and all(tuple(s) == ('GESTORA-ALFA', 'FUNDO-ALFA') for s in scopes), 'policy scopes')
    from .security import registry
    keys = registry(config['keys'])
    algs = {'ECDSA': (ECDSA,), 'ML_DSA': (ML_DSA,), 'DUAL': (ECDSA, ML_DSA)}[profile]
    signing, trusted = selected['signingKeyIds'], selected['trustedKeyIds']
    require(isinstance(signing, list) and isinstance(trusted, list) and
            len(signing) == len(trusted) == len(algs) and
            len(set(signing)) == len(signing) and len(set(trusted)) == len(trusted),
            'policy signers')
    for alg, sign_id, trust_id in zip(algs, signing, trusted):
        require(sign_id == trust_id and sign_id in keys and
                (keys[sign_id].sender, keys[sign_id].algorithm, keys[sign_id].state) ==
                (sender, alg, 'ACTIVE'),
                'policy key binding')
    policy = direction(integration, response=response, signing_key_id=signing[0],
                       trusted_key_ids=trusted, wire=wire, profile=profile,
                       pq_key_id=signing[-1] if ML_DSA in algs else None)
    return Direction(policy.sender, policy.recipient, policy.sender_dns, policy.recipient_dns,
                     policy.environment, policy.key_ids, policy.signing_key_id, policy.actions,
                     frozenset(map(tuple, scopes)), policy.wire, policy.profile, policy.pq_key_id,
                     selected['version'], selected['tlsGroup']), keys
