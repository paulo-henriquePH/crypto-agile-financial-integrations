"""Revalidate S5-15 build inputs and prepare candidate images; never approve them."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from time import monotonic, monotonic_ns

from . import final_idle, pilot
from .final_plan import hex_sha, require, wire
from .final_store import offline_output, plain, private_path, save

REVISION = "11354fdddd4c2de15db245c73dcf44461006ebb6"
BASE = "f91116357a08b249eee8bab7213f46a1d37f4e5c"
FIXTURE = "fixtures/s3-07.json"
FIXTURE_SHA = "82cad9049f2fe89358da170a4134eeea1ecf7dfaeaca69c295dd8c432c49c1fc"
FIXTURE_EXPORT_SHA = "2a3f179901d853261f13cac383a8354676ecb2b08f27828e90eae534008cb358"
INDEX_SHA = "2f4c739cb4762a7172eeef55439c932ee053032088466cb775a74996b4711a1a"
EVENTS_SHA = "a77f911fda37f009dd0b6ddf28758d830923107cf8a91bf68ac856ca6cfa23a7"
PREP_SHA = "43ea4f9ad1d16f1430db2e1cdd816cf1f909590d2e039d0c379794da9d67164b"
TRANSPORT = "sha256:db1fc235a140b05fabc381484e1de57b8f781377fe282c24120198ef41c734e6"
DB = "postgres:17.7-bookworm@sha256:86e0b703649d7a792bd9243ee28afc9d8f7c6b2b5638077c9d6882d4d472bbfd"
DB_ID = "sha256:e9243ab06e47223dedeb3c129fa9ece8d37f506bdc6ee943afb9335f98bb4854"
PLUGIN_SHA = "386b244120ed1a4484596bd337bbb02ab272d55a4444285cb26bf9421d37a3dd"
RECIPES = {
    "platform": ("deploy/platform/Dockerfile", "FROM cafi-transport:s2-03"),
    "custodian": ("deploy/custodian/Dockerfile", "FROM ${PLATFORM_IMAGE}"),
    "administrator": ("deploy/administrator/Dockerfile", "FROM ${PLATFORM_IMAGE}"),
    "peer": ("scripts/verify-migration/Dockerfile", "FROM cafi-platform:migration"),
}
PARENT = "cafi-s502-parent.invalid/base"
REVIEW_CHECKS = ("s501ApprovalAndPins", "exactGitContextAndRecipes", "buildLogsAndNoOtherContainers",
                 "ociManifestsConfigsAndParentLayers", "localImageIdsAndPinnedPostgres")
MIN_FREE_GIB = 45  # protect the 33 GiB planning floor plus a separate scratch margin


def verify_builder(version, inspection):
    require(re.search(rb"\bbuildx v0\.38\.1 0dbe87f36ed472fe36b6796c3f70b4210a731fc5\b", version),
            "unreviewed Buildx version")
    for field, value in ((b"Driver", b"docker"), (b"Endpoint", b"default"), (b"Status", b"running"),
                         (b"BuildKit version", b"v0.34.2")):
        pattern = rb"^" + field + rb":[ \t]*([^\r\n]*)"
        require(re.findall(pattern, inspection, re.M) == [value], "unreviewed Buildx/BuildKit driver, node or version")
    require(re.search(rb"^Platforms:[ \t]+linux/amd64(?:,|[\r\n]|$)", inspection, re.M),
            "original builder does not report linux/amd64")


def verify_builder_evidence(dest, candidate):
    named = {"daemon": "command-001.out", "buildx": "command-002.out", "builder": "command-003.out"}
    proof = candidate.get("builderEvidence", {})
    require(set(proof) == set(named) and all((dest / name).is_file() and plain(dest / name) and
            hash_file(dest / name) == proof[key] for key, name in named.items()), "build tool evidence differs")
    require((dest / named["daemon"]).read_bytes().strip() in
            (b"Docker Desktop|linux|amd64", b"Docker Desktop|linux|x86_64"), "unreviewed image daemon")
    verify_builder((dest / named["buildx"]).read_bytes(), (dest / named["builder"]).read_bytes())


def hash_file(path):
    with path.open("rb") as stream:
        return sha256_stream(stream)


def sha256_stream(stream):
    from hashlib import file_digest
    return file_digest(stream, "sha256").hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=pilot.ROOT, timeout=60)


def expected_context(old_index):
    require(hash_file(old_index) == INDEX_SHA, "S5-01 context manifest differs")
    approved = dict(line.split("  ", 1)[::-1] for line in old_index.read_text(encoding="utf-8").splitlines())
    require(len(approved) == 240 and FIXTURE not in approved, "unexpected reviewed context selection")
    selected = sorted([*approved, FIXTURE])
    listed = git("ls-tree", "-rz", REVISION, "--", *selected).split(b"\0")
    require(len(listed) == len(selected)+1, "context paths missing or expanded")
    for row in listed[:-1]:
        meta, name = row.split(b"\t", 1)
        require(meta.split()[0] in (b"100644", b"100755") and name.decode() in selected,
                "nonregular or unrelated Git input")
    require(not git("diff", "--name-only", BASE, REVISION, "--", *(n for n in approved if n != ".dockerignore")),
            "previously approved source or dependency changed")
    return selected, approved


def prepare(dest, old, proof, executor):
    for name, digest in (("context-inputs.sha256", INDEX_SHA), ("build-events.jsonl", EVENTS_SHA)):
        require(hash_file(old / name) == digest, f"S5-01 {name}: SHA-256 differs")
    require(hash_file(proof) == PREP_SHA, "S5-01 image evidence differs")
    selected, approved = expected_context(old / "context-inputs.sha256")
    ctx = dest / "checkout"
    ctx.mkdir()
    archive = dest / "context.tar"
    require(sha256(git("show", f"{REVISION}:{FIXTURE}")).hexdigest() == FIXTURE_SHA, "fixture Git blob differs")
    # Reproduce the old Windows export bytes, including Git attributes. Keep
    # the canonical fixture blob SHA separate from the CRLF export digest.
    archive.write_bytes(git("-c", "core.autocrlf=true", "-c", "core.eol=crlf",
                            "archive", "--format=tar", REVISION, "--", *selected))
    with tarfile.open(archive) as stream:
        files = {m.name: m for m in stream if m.isfile()}
        require(set(files) == set(selected) and all(m.isfile() or m.isdir() for m in stream.getmembers()),
                "context archive differs from the approved selection")
        for name in selected:
            target = ctx / name
            data = stream.extractfile(files[name]).read()
            expected = FIXTURE_EXPORT_SHA if name == FIXTURE else approved.get(name)
            if name != ".dockerignore":
                require(sha256(data).hexdigest() == expected, f"context source differs: {name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    contexts = {name: hash_file(ctx / name) for name in selected}
    recipes = {}
    for role, (name, original) in RECIPES.items():
        data = (ctx / name).read_text(encoding="utf-8")
        require([line for line in data.splitlines() if line.startswith("FROM ")] == [original],
                f"{role}: unreviewed recipe parents")
        revised = dest / (role + ".Dockerfile")
        revised.write_bytes(data.replace(original, f"FROM {PARENT}", 1).encode())
        recipes[role] = dict(source=name, originalSHA256=contexts[name], derivedSHA256=hash_file(revised))
    manifest = dict(schema="cafi-s502-image-inputs/1", imageRevision=REVISION, parentRevision=BASE,
                    originalPreparationSHA256=PREP_SHA, originalEventsSHA256=EVENTS_SHA,
                    originalContextSHA256=INDEX_SHA, executor=executor, contextTarSHA256=hash_file(archive),
                    inputs=contexts, fixtureGitBlobSHA256=FIXTURE_SHA, archiveLineEndings="reviewed Windows export",
                    recipes=recipes, parentTransport=TRANSPORT, postgres=DB, postgresId=DB_ID,
                    sourceDateEpoch=int(git("show", "-s", "--format=%ct", REVISION)))
    save(dest / "inputs.json", manifest)
    return manifest


def verify_candidate(dest, old, original_preparation):
    """Check the package offline; a successful check cannot write an approval."""
    require(hash_file(original_preparation) == PREP_SHA and
            hash_file(old / "build-events.jsonl") == EVENTS_SHA, "original preparation changed")
    inputs = json.loads((dest / "inputs.json").read_bytes())
    candidate = json.loads((dest / "image-candidate.json").read_bytes())
    observations = final_idle.review_batch(dest, candidate, RECIPES)
    verify_builder_evidence(dest, candidate)
    selected, previous = expected_context(old / "context-inputs.sha256")
    archive = git("-c", "core.autocrlf=true", "-c", "core.eol=crlf", "archive", "--format=tar", REVISION, "--", *selected)
    require(candidate["approved"] is False and inputs["imageRevision"] == candidate["imageRevision"] == REVISION
            and inputs["originalEventsSHA256"] == EVENTS_SHA and inputs["originalPreparationSHA256"] == PREP_SHA
            and inputs["originalContextSHA256"] == INDEX_SHA and
            hash_file(dest / "inputs.json") == candidate["inputManifestSHA256"] and
            sha256(archive).hexdigest() == inputs["contextTarSHA256"] == hash_file(dest / "context.tar"),
            "candidate context is not the reproducible archive of the reviewed revision")
    tree = dest / "checkout"
    require({p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()} == set(selected) == set(inputs["inputs"]),
            "unexpected files in build context")
    previous[FIXTURE] = FIXTURE_EXPORT_SHA
    previous[".dockerignore"] = sha256(git("show", f"{REVISION}:.dockerignore").replace(b"\r\n", b"\n")).hexdigest()
    with tarfile.open(dest / "context.tar") as stream:
        for name in selected:
            expected = inputs["inputs"][name]
            raw = stream.extractfile(name).read()
            require(sha256(raw).hexdigest() == expected == hash_file(tree / name), f"{name}: context differs")
            actual = sha256(raw.replace(b"\r\n", b"\n")).hexdigest() if name == ".dockerignore" else expected
            require(previous[name] == actual, f"{name}: not the approved Git input")
    images = candidate["images"]
    require(set(images) == {*RECIPES, "db"} and images["db"] == {"id": DB_ID, "reference": DB},
            "pinned PostgreSQL or candidate inventory differs")
    parent = oci(old / "oci-transport", TRANSPORT)
    for role, (source, original) in RECIPES.items():
        row = images[role]
        target = dest / f"{role}.Dockerfile"
        expected = (tree / source).read_text(encoding="utf-8").replace(original, f"FROM {PARENT}", 1).encode()
        metadata = dest / f"{role}-buildkit.json"
        require(sha256(expected).hexdigest() == hash_file(target) == inputs["recipes"][role]["derivedSHA256"] and
                hash_file(metadata) == row["buildkitSHA256"] and
                json.loads(metadata.read_bytes())["containerimage.digest"] == row["manifest"] and
                hash_file(dest / f"{role}-build.out") == row["buildLogSHA256"], f"{role}: build inputs/logs differ")
        observed = oci(dest / f"oci-{role}", row["manifest"])
        require(all(row[k] == v for k, v in observed.items()) and row["id"] == row["manifest"] and
                row["parentManifest"] == parent["manifest"] and row["layers"][:len(parent["layers"])] == parent["layers"],
                f"{role}: verified local OCI or parent differs")
        if role == "platform":
            parent = row
    return dict(imageRevision=REVISION, originalPreparationSHA256=PREP_SHA,
                 candidateSHA256=hash_file(dest / "image-candidate.json"), inputsSHA256=hash_file(dest / "inputs.json"),
                 idleEvidenceSHA256=candidate["idleEvidenceSHA256"], watchdogChecks=observations,
                 images={k: v["id"] for k, v in images.items()}, approved=False)


def oci(directory, digest):
    valid = lambda d: isinstance(d, str) and d.startswith("sha256:") and hex_sha(d[7:])

    def blob(d):
        require(valid(d), "invalid OCI digest")
        path = directory / "blobs/sha256" / d[7:]
        require(hash_file(path) == d[7:], "OCI blob differs")
        return path

    require(digest in {d["digest"] for d in json.loads((directory / "index.json").read_bytes())["manifests"]},
            "OCI manifest not selected in local export")
    manifest = json.loads(blob(digest).read_bytes())
    config = manifest["config"]["digest"]
    cfg = json.loads(blob(config).read_bytes())
    require((cfg["os"], cfg["architecture"]) == ("linux", "amd64"), "OCI platform differs")
    layers = [r["digest"] for r in manifest["layers"]]
    for layer in layers:
        blob(layer)
    return dict(manifest=digest, config=config, layers=layers)


def build(dest, spec, old, cli, batch):
    require(os.name == "nt" and re.fullmatch(r"[a-z0-9-]{6,28}", batch),
            "build is restricted to the local Docker Desktop Windows pipe with a new batch label")
    def check_space(label):
        free = shutil.disk_usage(dest).free
        save(dest / f"{label}-disk.json", dict(observedAt=datetime.now(UTC).isoformat(),
                                               freeBytes=free, floorBytes=MIN_FREE_GIB * 1024**3))
        require(free >= MIN_FREE_GIB * 1024**3, "insufficient host space to preserve the evidence floor and scratch")

    check_space("initial")
    plugin = old / "cli-local/cli-plugins/docker-buildx.exe"
    require(hash_file(plugin) == PLUGIN_SHA, "locally verified Buildx binary differs")
    config = dest / "cli"
    (config / "cli-plugins").mkdir(parents=True)
    shutil.copyfile(plugin, config / "cli-plugins/docker-buildx.exe")
    argv = [str(cli.resolve(strict=True)), "--config", str(config), "--host", "npipe:////./pipe/dockerDesktopLinuxEngine"]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DOCKER_", "BUILDX_", "BUILDKIT_"))}
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        env.pop(key, None)
        env.pop(key.lower(), None)
    counter = 0

    def log(command, rc, out=b""):
        nonlocal counter
        counter += 1
        path = dest / f"command-{counter:03}.out"
        path.write_bytes(out)
        save(dest / f"command-{counter:03}.json", dict(argv=command, exit=rc, stdoutSHA256=hash_file(path)))

    def call(*args, check=True):
        command = [*argv, *args]
        run = subprocess.run(command, cwd=dest, env=env, capture_output=True, timeout=45)
        if args == ("buildx", "inspect", "default"):
            # Review only the approved driver/node/version/platform fields; no
            # daemon labels or incidental stderr from this discovery probe.
            selected = (line for line in run.stdout.splitlines() if
                        line.startswith((b"Driver:", b"Endpoint:", b"Status:", b"BuildKit version:", b"Platforms:")))
            log(command, run.returncode, b"\n".join(selected) + b"\n")
        else:
            log(command, run.returncode, run.stdout + run.stderr)
        require(not check or run.returncode == 0, f"{args[0]} failed ({run.returncode}); see command log")
        return run

    info = call("info", "--format", "{{.OperatingSystem}}|{{.OSType}}|{{.Architecture}}").stdout.decode().strip()
    require(info in ("Docker Desktop|linux|x86_64", "Docker Desktop|linux|amd64"), "not the qualified daemon family")
    verify_builder(call("buildx", "version").stdout, call("buildx", "inspect", "default").stdout)
    actual_db = call("image", "inspect", "--platform", "linux/amd64", "--format", "{{.Id}}",
                     "docker.io/library/" + DB).stdout.decode().strip()
    require(actual_db == DB_ID, "pinned PostgreSQL ID differs")
    parent_path = old / "oci-transport"
    parent = oci(parent_path, TRANSPORT)
    historical = [json.loads(line) for line in (old / "build-events.jsonl").read_text(encoding="utf-8-sig").splitlines()]
    reviewed, = [row for row in historical if row.get("stage") == "image" and row.get("role") == "transport"]
    require(parent["config"] == reviewed["configDigest"], "retained reviewed transport config differs")
    images = {"db": {"id": DB_ID, "reference": DB}}
    idle_evidence = {}
    for role in RECIPES:
        if role != "platform":
            parent_path = dest / "oci-platform"
            parent = images["platform"]
        tag = f"cafi-s502-{batch}-{role}:{REVISION[:7]}"
        absent = call("image", "inspect", tag, check=False)
        require(absent.returncode == 1 and b"No such image" in absent.stderr, "new tag is not confirmed absent")
        metadata = dest / f"{role}-buildkit.json"
        command = [*argv, "buildx", "build", "--builder", "default", "--platform", "linux/amd64",
                   "--progress", "plain", "--no-cache", "--pull=false", "--load", "--provenance=false",
                   "--sbom=false", "--network", "none" if role in ("custodian", "administrator") else "default",
                   "--resource", "memory=2g", "--resource", "cpu-quota=150000",
                   "--build-arg", f"SOURCE_DATE_EPOCH={spec['sourceDateEpoch']}", "--metadata-file", str(metadata),
                   "--build-context", f"{PARENT}=oci-layout://{parent_path.as_posix()}@{parent['manifest']}",
                   "--file", str(dest / (role + ".Dockerfile")), "--tag", tag, str(dest / "checkout")]
        check_space(role + "-pre")
        captured = dest / f"{role}-build.out"
        receipt_path = dest / f"{role}-idle.jsonl"
        command_path = dest / f"{role}-command.json"
        with final_idle.Receipt(receipt_path, role, batch, argv, env) as idle, captured.open("xb") as stream:
            idle.observe("pre")
            started_at, started_ns = datetime.now(UTC), monotonic_ns()
            proc = None
            try:
                proc = subprocess.Popen(command, cwd=dest, env=env, stdout=stream, stderr=subprocess.STDOUT)
                start = monotonic()
                while proc.poll() is None:
                    require(monotonic() - start < 600, f"{role}: build deadline elapsed")
                    try:
                        proc.wait(timeout=final_idle.PERIOD_SECONDS)
                    except subprocess.TimeoutExpired:
                        idle.observe("watchdog")
            finally:
                if proc is not None and proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=15)
                finished_ns, finished_at = monotonic_ns(), datetime.now(UTC)
                try:
                    idle.observe("post")
                finally:
                    save(command_path, dict(argv=command, exit=proc.returncode if proc is not None else None,
                                            role=role, batch=batch, startedNs=started_ns, finishedNs=finished_ns,
                                            startedAt=started_at.isoformat(), finishedAt=finished_at.isoformat()))
        require(proc.returncode == 0, f"{role}: build failed; see build log")
        idle_evidence[role] = dict(receiptsSHA256=hash_file(receipt_path), commandSHA256=hash_file(command_path))
        final_idle.review_role(dest, role, batch, idle_evidence[role])
        check_space(role + "-export")
        manifest = json.loads(metadata.read_bytes())["containerimage.digest"]
        ident = call("image", "inspect", "--platform", "linux/amd64", "--format", "{{.Id}}", tag).stdout.decode().strip()
        tar = dest / f"{role}-image.tar"
        call("image", "save", "--platform", "linux/amd64", "--output", str(tar), tag)
        layout = dest / f"oci-{role}"
        with tarfile.open(tar) as stream:
            stream.extractall(layout, filter="data")
        observed = oci(layout, manifest)
        require(ident == manifest and observed["layers"][:len(parent["layers"])] == parent["layers"],
                f"{role}: image identity or parent layers differ")
        images[role] = dict(observed, id=ident, tag=tag, parentManifest=parent["manifest"],
                            buildLogSHA256=hash_file(captured), buildkitSHA256=hash_file(metadata))
        save(dest / f"{role}-verified.json", images[role])
    check_space("retained")
    report = dict(schema="cafi-s502-image-candidate/2", imageRevision=REVISION, executor=spec["executor"], batch=batch,
                   inputManifestSHA256=hash_file(dest / "inputs.json"), originalPreparationSHA256=PREP_SHA,
                   images=images, approved=False, idleScope="point-observations-not-continuous-isolation",
                   idleEvidence=idle_evidence, idleEvidenceSHA256=sha256(wire(idle_evidence)).hexdigest(),
                   builderEvidence={key: hash_file(dest / f"command-{n:03}.out")
                                    for n, key in enumerate(("daemon", "buildx", "builder"), 1)})
    final_idle.review_batch(dest, report, RECIPES)
    verify_builder_evidence(dest, report)
    save(dest / "image-candidate.json", report)
    return report


def reviewed_addendum(private, relative, digest, approval_sha, revision, images):
    """A build never emits this disposition. A reviewer supplies it separately."""
    require(hex_sha(digest) and hex_sha(approval_sha), "invalid image review or S5-01 approval SHA-256")
    review_path = private_path(private / relative, private)
    require(review_path.name == "image-review.json" and review_path.is_file(),
            "independent image-review.json is required")
    require(hash_file(review_path) == digest, "independent image review SHA-256 differs")
    review = json.loads(review_path.read_bytes())
    dest = review_path.parent
    candidate_file = private_path(dest / "image-candidate.json", private)
    inputs_file = private_path(dest / "inputs.json", private)
    candidate = json.loads(candidate_file.read_bytes())
    inputs = json.loads(inputs_file.read_bytes())
    require(review["schema"] == "cafi-s502-image-review/1" and review["result"] == "approved" and
            re.fullmatch(r"[A-Za-z0-9_-]{5,100}", review["reviewer"]) and
            review["reviewer"] != candidate["executor"] == inputs["executor"] and
            set(review["checks"]) == set(REVIEW_CHECKS) and all(review["checks"][k] is True for k in REVIEW_CHECKS),
            "independent review missing or not approved")
    require(review["s501ApprovalSHA256"] == approval_sha and
            review["candidateSHA256"] == hash_file(candidate_file) and
            review["inputsSHA256"] == candidate["inputManifestSHA256"] == hash_file(inputs_file),
            "review does not bind the candidate, inputs and original S5-01 approval")
    require(review["imageRevision"] == candidate["imageRevision"] == inputs["imageRevision"] == revision == REVISION
            and candidate["schema"] == "cafi-s502-image-candidate/2" and candidate["approved"] is False
            and candidate["originalPreparationSHA256"] == inputs["originalPreparationSHA256"] == PREP_SHA
            and inputs["parentRevision"] == BASE and inputs["parentTransport"] == TRANSPORT
            and inputs["postgres"] == DB and inputs["postgresId"] == DB_ID
            and inputs["fixtureGitBlobSHA256"] == FIXTURE_SHA,
            "candidate is not the reviewed revalidation of the S5-15 context and pins")
    recorded = candidate["images"]
    require({k: row["id"] for k, row in recorded.items()} == review["images"] == images and
            set(images) == {*RECIPES, "db"} and images["db"] == DB_ID, "reviewed image IDs differ from qualification")
    require(review["idleEvidenceSHA256"] == candidate["idleEvidenceSHA256"],
            "review must bind the contemporaneous build receipts")
    for role in RECIPES:
        private_path(dest / f"{role}-idle.jsonl", private)
        private_path(dest / f"{role}-command.json", private)
    final_idle.review_batch(dest, candidate, RECIPES)
    verify_builder_evidence(dest, candidate)
    for role, (recipe, _) in RECIPES.items():
        observed = recorded[role]
        parent = TRANSPORT if role == "platform" else recorded["platform"]["manifest"]
        require(observed["id"] == observed["manifest"] and observed["parentManifest"] == parent and
                inputs["recipes"][role]["source"] == recipe and
                hash_file(private_path(dest / f"{role}.Dockerfile", private)) ==
                inputs["recipes"][role]["derivedSHA256"] and
                hash_file(private_path(dest / f"{role}-build.out", private)) == observed["buildLogSHA256"] and
                hash_file(private_path(dest / f"{role}-buildkit.json", private)) == observed["buildkitSHA256"],
                f"{role}: reviewed recipe, build evidence or parent identity differs")
    return review


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--previous", type=Path, required=True)
    p.add_argument("--s501-preparation", type=Path, required=True)
    p.add_argument("--executor")
    p.add_argument("--verify-only", action="store_true", help="verify existing evidence without Docker or approval")
    p.add_argument("--docker", type=Path)
    p.add_argument("--build-batch", help="explicitly run bounded local nonexperimental builds in a fresh batch")
    args = p.parse_args()
    try:
        require(os.name == "nt", "prepare on the authorized Windows station")
        private = (Path(os.environ["LOCALAPPDATA"]) / "CAFI").resolve(strict=True)
        if args.verify_only:
            require(not args.build_batch and not args.docker, "verification alone does not run Docker")
            print(wire(verify_candidate(private_path(args.out, private),
                                        args.previous, args.s501_preparation)).decode(), end="")
            return 0
        out = offline_output(args.out, private)
        require(args.executor and re.fullmatch(r"[A-Za-z0-9_-]{5,100}", args.executor), "invalid executor reference")
        require(not args.build_batch or args.docker, "explicit local Docker CLI required for builds")
        out.mkdir(mode=0o700)
        spec = prepare(out, args.previous, args.s501_preparation, args.executor)
        if args.build_batch:
            build(out, spec, args.previous, args.docker, args.build_batch)
        print(wire(dict(path=str(out), inputsSHA256=hash_file(out / "inputs.json"), approved=False)).decode(), end="")
        return 0
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        print(f"blocked: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
