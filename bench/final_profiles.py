"""Replay the witnesses emitted by the existing S3 REST/SOAP lab verifiers."""

from .final_plan import hex_sha, require
from .sources import SIGNATURES

REST_LABEL = {"ECDSA": "jws-es256", "ML_DSA": "jws-ml65", "DUAL": "jws-dual"}
REST_REQUESTS = {"wrong-recipient", "wrong-environment", "duplicate-json", "expired", "wrong-key"}
SOAP_REQUESTS = {"modified-body", "duplicate-body", "substituted-content", "wrong-reference", "wrong-key",
                 "invalid-signature", "doctype", "entity", "expired", "wrong-recipient", "wrong-environment",
                 "wrong-action"}
SOAP_FAULTS = {"fault-reason", "fault-code", "fault-detail"}
TLS_REJECTS = {"wrong-server-name", "missing-client-certificate", "disjoint-group"}
XML_DRAFT = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"
CLASSIC_SOAP = {"body-changed", "body-duplicate", "content-duplicate", "reference-external", "wrong-key",
                "invalid-signature", "doctype", "draft-ml-dsa-uri"}


def exact_labels(observed, expected, where):
    require(isinstance(observed, list) and all(isinstance(s, str) for s in observed) and
            len(observed) == len(expected) and set(observed) == expected, f"{where}: required controls differ")


def creation_controls(link):
    labels = {"duplicate-json", "wrong-key", "financial-number"}
    labels.update("invalid-" + kid for kid in link["requestKeyIds"])
    if link["profile"] == "ECDSA":
        labels.update(("classic-rejects-dual", "legacy-on-v2"))
    if link["profile"] == "DUAL":
        labels.update(("missing-0", "missing-1", "reclassified-classic", "repeated-signer"))
    return labels


def directional_controls(link, direction):
    require(direction in ("request", "response"), "unknown control direction")
    algs = [sig[0] for sig in SIGNATURES[link["profile"]]]
    ids = link[f"{direction}KeyIds"]
    require(len(ids) == len(algs), "planned policy has no signers for this direction")
    return {f"{kind}-{algorithm}" for kind in (("invalid", "missing") if len(ids) == 2 else ("invalid",))
            for algorithm in algs}


def expected_xml_rejection(draft):
    require(draft == {"revision": 11, "uri": XML_DRAFT, "signatureBytes": 3309, "primitiveVerified": True,
                      "signxml": "URI not recognized", "connector": "unsupported"} and
            draft["primitiveVerified"] is True, "pinned XML draft rejection is not witnessed")
    return draft


def matched_listener(sample, witness, link=None):
    expected = dict(messageId=sample["messageId"], correlationId=sample["correlationId"],
                    requestBytes=sample["client"]["bodySent"], responseBytes=sample["client"]["bodyReceived"])
    if link is not None:
        expected["keyIds"] = link["responseKeyIds"]
    require(all(witness.get(key) == value for key, value in expected.items()) and
            str(witness.get("group")).upper() == sample["tlsGroup"],
            "financial verifier witness does not match the measured listener")


def profile_witness(case, data, run_id):
    """Use only the scheduled cell's policy to decide which controls are required."""
    links = case["links"]
    policy = next(iter(links.values()))
    tls = policy["tlsGroup"]
    protocol = case["protocol"]
    expected = REST_LABEL[policy["profile"]] if protocol == "REST" else "wsse-es256"
    require((data["runId"], data["profile"], str(data["group"]).upper(), data["policyVersion"]) ==
            (run_id, expected, tls, 1) and type(data["policyVersion"]) is int and hex_sha(data["boletaSHA256"])
            and isinstance(data["operationId"], str) and data["operationId"], "profile witness differs from scheduled cell")
    require(set(data["samples"]) == set(links) and type(data["financialEffects"]) is int
            and data["financialEffects"] == 2, "profile financial effects or links differ")
    if protocol == "REST":
        require(data["result"] == "SETTLED" and data["operations"] == data["inbox"] == 1 and
                set(data["links"]) == set(links), "REST financial witness incomplete")
        for link in links:
            matched_listener(data["samples"][link], data["links"][link], links[link])
        negative = data["negatives"]
        exact_labels(negative["creation"]["rejected"], creation_controls(links["platform"]), "REST create request")
        for name, link, status in (("manager", "platform", 200), ("custodianAbsent", "custodian", 404),
                                   ("custodianResult", "custodian", 200)):
            row = negative[name]
            require(row["status"] == status, f"{name}: expected authenticated status differs")
            exact_labels(row["requests"], REST_REQUESTS | directional_controls(links[link], "request"),
                         f"{name} request")
            exact_labels(row["responses"], directional_controls(links[link], "response"), f"{name} response")
        exact_labels(negative["custodianSubmit"]["rejected"], directional_controls(links["custodian"], "request"),
                     "custodian submit request")
    else:
        require(data["financial"] == "SETTLED/MATCHED" and data["administratorSnapshots"] == 2
                and data["administratorInbox"] == 2, "SOAP financial witness incomplete")
        matched_listener(data["samples"]["administrator"], data["register"])
        exact_labels(data["negatives"]["rejected"], SOAP_REQUESTS, "SOAP request")
        fault = data["signedFault"]
        require(fault["status"] == 400 and fault["rejected"] == dict.fromkeys(SOAP_FAULTS, "rejected") and
                fault["requestId"] and fault["responseId"] and fault["requestId"] != fault["responseId"],
                "SOAP response/Fault control differs")
        require(data["tlsNegatives"]["expectedGroup"] == tls, "SOAP TLS control belongs to another cell")
        exact_labels(data["tlsNegatives"]["rejected"], TLS_REJECTS, "SOAP TLS")
        boundary = [(r["maxSuccessBytes"], r["accepted"]) for r in data["sizeBoundary"]["cases"]]
        require(boundary == [(262144, True), (262145, False)] and
                all(type(accepted) is bool for _, accepted in boundary), "SOAP size controls differ")
        expected_xml_rejection(data["draft"])
    return data
