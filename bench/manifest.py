"""Schema-backed preparation gate; requires jsonschema only at validation time."""
import json
from pathlib import Path


SCHEMA = Path(__file__).with_name("manifest.schema.json")


def validate(manifest):
    from jsonschema import Draft202012Validator

    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    errors = sorted(Draft202012Validator(schema).iter_errors(manifest), key=lambda e: str(e.path))
    if errors:
        raise ValueError("; ".join(f"{'.'.join(map(str, e.path))}: {e.message}" for e in errors))
    scenario, security = manifest["scenario"], manifest["security"]
    cell = scenario["cell"]
    group, profile = {
        "C1": ("X25519", "ECDSA"), "C2": ("X25519", "ML_DSA"),
        "C3": ("X25519", "DUAL"), "C4": ("X25519MLKEM768", "ECDSA"),
        "C5": ("X25519MLKEM768", "ML_DSA"), "C6": ("X25519MLKEM768", "DUAL"),
    }[cell]
    if (security["tlsGroup"], security["profile"]) != (group, profile):
        raise ValueError("cell differs from configured group/profile")
    if scenario["protocol"] in ("SOAP", "both") and cell not in ("C1", "C4"):
        raise ValueError("SOAP PQ/DUAL is blocked")
    if scenario["protocol"] == "SOAP" and security["binding"] != "wsse":
        raise ValueError("SOAP requires WS-Security for the equivalent adapter")
    if scenario["protocol"] == "REST" and security["binding"] == "wsse":
        raise ValueError("REST cannot use WS-Security")
    if scenario["kind"] == "migration":
        transition = manifest["transition"]
        if transition["toCell"] != cell or (transition["fromCell"] == cell) != scenario["operation"].startswith("rotate-"):
            raise ValueError("only rotation preserves the cell; target must equal configured cell")
        if scenario["protocol"] in ("SOAP", "both") and transition["fromCell"] not in ("C1", "C4"):
            raise ValueError("SOAP transition from PQ/DUAL is blocked")
        if transition["activateAfterSeconds"] >= manifest["load"]["durationSeconds"]:
            raise ValueError("activation must occur during offered load")
    if manifest["network"]["mode"] == "loopback" and manifest["network"]["rttMs"] != 0:
        raise ValueError("loopback requires zero emulated RTT")
    if manifest["network"]["mode"] == "emulated" and manifest["network"]["rttMs"] not in (20, 80):
        raise ValueError("emulated RTT must be 20 or 80 ms")
    return manifest


def order(manifests, seed):
    """Interleave scenarios in each independent round, never treat requests as replicates."""
    import random
    if not manifests:
        raise ValueError("no scenarios")
    count = manifests[0]["sampling"]["independentRuns"]
    if any(m["sampling"]["independentRuns"] != count for m in manifests):
        raise ValueError("run counts differ")
    rng = random.Random(seed)
    for repeat in range(count):
        indices = list(range(len(manifests)))
        rng.shuffle(indices)
        for index in indices:
            yield repeat, index
