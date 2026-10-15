#!/usr/bin/env python3
"""Fixed-recipe development release builder; never enabled on production hosts.

The queue contains identifiers only. Source, registry, credentials and recipe are
operator configuration, never request parameters. Docker is available only here.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time
from datetime import datetime, timezone
import urllib.request
import urllib.error

RUNTIME = "docker.io/library/odoo@sha256:94a4f480b8039dc9ca2bca9e77e59f97d3311f66e2aad663cf2670be9c66d4ea"
SYFT = "anchore/syft:v1.29.0@sha256:e86b0ba0b1d2fe8a2e9f96ed9b22033df9781f43b9a7eb27c57e6c89234946bc"
GRYPE = "anchore/grype:v0.118.0@sha256:8a93fc48da96bd6ec5981279d099b69de11541dc68fdf222fb9161f8ff284af7"
SOURCE_ROOTS = ("addons", "contracts", "dependencies", "tools", "deploy")
EXCLUDED = {".git", ".agents", ".codex", ".claude", ".venv", "venv", "node_modules", "target", "build", "dist", "release", "secrets", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".cache"}
SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".env", ".pyc", ".pyo"}


def canonical(value):
    """JCS for this manifest's integer/string JSON subset (no floats)."""
    if isinstance(value, float):
        raise ValueError("floating-point manifest values are unsupported")
    if isinstance(value, dict):
        return "{" + ",".join(canonical(k) + ":" + canonical(value[k]) for k in sorted(value, key=lambda k: k.encode("utf-16be"))) + "}"
    if isinstance(value, list):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w") as handle:
        handle.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def allowed(path):
    return not any(part in EXCLUDED or part.startswith(".env") or part.startswith("infisical.") for part in path.parts) and path.suffix.lower() not in SECRET_SUFFIXES


def snapshot(source, destination):
    """Copy only fixed build inputs, including new files, without following links.

    Hash copied bytes and mode bits, not the changing source. Reject symlinks and
    files changing while read. A second inventory/read detects concurrent edits.
    """
    source, destination = Path(source), Path(destination)
    git = ["git", "-c", "safe.directory=" + str(source), "-C", str(source)]
    base = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    dirty = bool(subprocess.check_output(git + ["status", "--porcelain", "--untracked-files=all"]))
    ignored = set(subprocess.check_output(git + ["ls-files", "--others", "--ignored", "--exclude-standard", "-z"]).decode().split("\0"))
    def inventory():
        paths = []
        for root in SOURCE_ROOTS:
            if (source / root).is_symlink():
                raise ValueError("symbolic links are not accepted in build input roots")
            for directory, dirs, files in os.walk(source / root, followlinks=False):
                relative = Path(directory).relative_to(source)
                for name in list(dirs):
                    entry = relative / name
                    if not allowed(entry):
                        dirs.remove(name)
                    elif (source / entry).is_symlink():
                        raise ValueError("symbolic links are not accepted in build inputs")
                for name in files:
                    entry = relative / name
                    recipe_input = root != "deploy" or entry.as_posix() == "deploy/Odoo.Dockerfile"
                    tooling_input = root != "tools" or (len(entry.parts) == 2 and entry.suffix == ".py")
                    if allowed(entry) and entry.as_posix() not in ignored and recipe_input and tooling_input:
                        paths.append(entry)
        return sorted(paths)
    paths = inventory()
    if not paths or not (source / "deploy/Odoo.Dockerfile").is_file():
        raise ValueError("configured source lacks the extension build recipe")
    records = []
    destination.mkdir(parents=True, exist_ok=False)
    for relative in paths:
        input_path = source / relative
        fd = os.open(input_path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("only regular build input files are supported")
            data = handle.read()
            after = os.fstat(handle.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("source changed during snapshot; request another build")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        executable = bool(before.st_mode & stat.S_IXUSR)
        target.chmod(0o755 if executable else 0o644)
        records.append([relative.as_posix(), executable, digest(data)])
    if inventory() != paths:
        raise ValueError("source changed during snapshot; request another build")
    for relative, executable, content_digest in records:
        entry = source / relative
        if entry.is_symlink() or digest(entry.read_bytes()) != content_digest or bool(entry.stat().st_mode & stat.S_IXUSR) != executable:
            raise ValueError("source changed during snapshot; request another build")
    return {"base_commit": base, "dirty": dirty, "snapshot_digest": digest(canonical(records).encode())}


class Builder:
    def __init__(self, job_id, update, inputs):
        self.job_id = str(job_id)
        self.update = update
        self.inputs = inputs
        self.root = Path(os.environ["CONTROL_LOCAL_RELEASE_BUILD_ROOT"]) / self.job_id
        self.source = self.root / "source"
        self.out = self.root / "output"
        self.registry = os.environ["CONTROL_LOCAL_RELEASE_REGISTRY_PREFIX"].rstrip("/")
        self.key = os.environ["CONTROL_LOCAL_RELEASE_SIGNING_KEY"]
        self.log = None

    def run(self, args, *, cwd=None, capture=False):
        # Log tool output locally, never command arguments (which may hold paths
        # to credentials). API exposes only stable stage/failure messages.
        result = subprocess.run(args, cwd=cwd, stdout=subprocess.PIPE if capture else self.log, stderr=self.log, text=capture, timeout=3600)
        if result.returncode:
            raise RuntimeError(f"{Path(args[0]).name} failed (exit {result.returncode}); see builder logs")
        return result.stdout.strip() if capture else None

    def evidence(self, name, path, kind="application/json"):
        tag = f"{self.registry}/extension-evidence:{self.job_id}-{name}"
        self.run(["oras", "push", "--plain-http", tag, "--artifact-type", kind, f"{path.name}:{kind}"], cwd=path.parent)
        subject = self.run(["oras", "resolve", "--plain-http", tag], capture=True)
        return {"reference": f"{self.registry}/extension-evidence@{subject}", "subject_digest": subject, "sha256_digest": digest(path.read_bytes())}

    def execute(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.out.mkdir(exist_ok=True)
        self.log = (self.root / "build.log").open("a")
        try:
            # Complete signed output is an immutable publication checkpoint.
            completed = self.out / "application-release.json"
            if completed.exists():
                return json.loads(completed.read_text())
            self.update("snapshotting")
            identity = snapshot(os.environ["CONTROL_LOCAL_RELEASE_SOURCE"], self.source)
            write_json(self.out / "source-snapshot.json", identity)
            self.update("building", **identity)
            runtime = self.runtime()
            extension = self.extension(runtime, identity)
            self.update("checking")
            self.qualify(extension)
            self.scan(runtime, extension)
            return self.manifest(runtime, extension, identity)
        finally:
            self.log.close()

    def runtime(self):
        raw = json.loads(self.run(["docker", "buildx", "imagetools", "inspect", "--raw", RUNTIME], capture=True))
        manifests = [m for m in raw["manifests"] if m["platform"].get("os") == "linux" and m["platform"].get("architecture") == "amd64"]
        if len(manifests) != 1:
            raise ValueError("official runtime does not resolve to one amd64 platform")
        manifest = manifests[0]["digest"]
        config = json.loads(self.run(["docker", "buildx", "imagetools", "inspect", "--raw", "docker.io/library/odoo@" + manifest], capture=True))["config"]["digest"]
        self.run(["docker", "pull", "--platform", "linux/amd64", RUNTIME])
        return {"official_source_ref": RUNTIME, "deployment_ref": RUNTIME, "subject_digest": RUNTIME.split("@")[1], "subject_kind": "image_index", "version": "19.0", "platforms": [{"platform": {"os": "linux", "architecture": "amd64"}, "manifest_digest": manifest, "config_digest": config, "evidence": {}}]}

    def extension(self, runtime, identity):
        tag = f"{self.registry}/mb-odoo-extension:{self.job_id}"
        platform = runtime["platforms"][0]
        build_args = {"TARGETARCH": "amd64", "SOURCE_COMMIT": identity["snapshot_digest"].split(":")[1], "SOURCE_REF": "development/" + os.environ.get("CONTROL_WORKSPACE", "development") + "/" + identity["base_commit"] + ("/dirty" if identity["dirty"] else "/clean"), "ODOO_RUNTIME_SOURCE_REF": RUNTIME, "ODOO_RUNTIME_DEPLOYMENT_REF": RUNTIME, "ODOO_RUNTIME_SUBJECT_DIGEST": runtime["subject_digest"], "ODOO_RUNTIME_SUBJECT_KIND": "image_index", "ODOO_RUNTIME_MANIFEST_DIGEST": platform["manifest_digest"], "ODOO_RUNTIME_CONFIG_DIGEST": platform["config_digest"]}
        args = ["docker", "buildx", "build", "--platform", "linux/amd64", "--provenance=false", "--file", str(self.source / "deploy/Odoo.Dockerfile"), "--tag", tag, "--metadata-file", str(self.out / "build-metadata.json"), "--load"]
        for name, value in build_args.items():
            args += ["--build-arg", f"{name}={value}"]
        self.run(args + [str(self.source)])
        self.run(["docker", "push", tag])
        ref = self.run(["docker", "image", "inspect", tag, "--format", "{{index .RepoDigests 0}}"], capture=True)
        config = self.run(["docker", "image", "inspect", tag, "--format", "{{.Id}}"], capture=True)
        container = self.run(["docker", "create", tag], capture=True)
        try:
            payload = self.out / "payload"
            payload.mkdir(exist_ok=True)
            self.run(["docker", "cp", container + ":/payload/.", str(payload)])
        finally:
            self.run(["docker", "rm", container])
        self.run(["cosign", "sign", "--yes", "--key", self.key, "--use-signing-config=false", "--tlog-upload=false", "--allow-http-registry", ref])
        signature = self.run(["cosign", "download", "signature", "--allow-http-registry", ref], capture=True)
        (self.out / "extension-signature.json").write_text(signature + "\n")
        return {"ref": ref, "config": config, "digest": ref.split("@")[1]}

    def qualify(self, extension):
        args = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--entrypoint", "python3", "-e", "PYTHONPATH=/opt/mb-extension/python", "-v", f"{self.source}:/src:ro", "-v", f"{self.out / 'payload'}:/opt/mb-extension:ro", RUNTIME]
        self.run(args + ["/src/tools/dependency_policy.py", "--runtime"])
        self.run(args + ["-c", "import qrcode, reportlab; assert qrcode and reportlab"])
        entrypoint = json.loads(self.run(["docker", "image", "inspect", RUNTIME, "--format", "{{json .Config.Entrypoint}}"], capture=True))
        if not entrypoint:
            raise ValueError("official runtime lacks its entrypoint")
        write_json(self.out / "runtime-capability-checks.json", {"status": "passed", "runtime": RUNTIME, "extension": extension["ref"], "python": "cp312", "qrcode": True, "reportlab": True, "read_only_root": True, "network_disabled": True, "dependency_policy": True, "official_entrypoint": True})

    def scan(self, runtime, extension):
        cache = self.root.parent / "grype-cache"
        cache.mkdir(exist_ok=True)
        for name, ref in (("runtime", RUNTIME), ("extension", extension["ref"])):
            args = ["docker", "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", f"{self.out}:/out"]
            self.run(args + [SYFT, "docker:" + ref, "-o", f"spdx-json=/out/{name}-sbom.json"])
            self.run(args + ["-v", f"{cache}:/.cache/grype", GRYPE, "docker:" + ref, "--only-fixed", "--fail-on", "critical", "-o", "json", "--file", f"/out/{name}-vulnerabilities.json"])
        database = json.loads((self.out / "runtime-vulnerabilities.json").read_text())["descriptor"]["db"]["status"]
        if not database["valid"]:
            raise RuntimeError("vulnerability scanner database is not valid")
        runtime["platforms"][0]["evidence"] = {"sbom": self.evidence("runtime-sbom", self.out / "runtime-sbom.json", "application/spdx+json"), "vulnerability_report": self.evidence("runtime-vulnerabilities", self.out / "runtime-vulnerabilities.json"), "scanner": "syft 1.29.0 / grype 0.118.0", "advisory_snapshot_at": database["built"], "policy_digest": digest((self.source / "dependencies/vulnerability-policy.json").read_bytes()), "sbom_kind": "observed", "capability_checks_digest": digest((self.out / "runtime-capability-checks.json").read_bytes())}
        write_json(self.out / "runtime-descriptor.json", runtime)
        write_json(self.out / "extension-evidence.json", {"signature_bundle": self.evidence("signature", self.out / "extension-signature.json"), "sbom": self.evidence("extension-sbom", self.out / "extension-sbom.json", "application/spdx+json"), "vulnerability_report": self.evidence("extension-vulnerabilities", self.out / "extension-vulnerabilities.json")})

    def manifest(self, runtime, extension, identity):
        self.run(["python3", str(self.source / "tools/release_metadata.py"), "--extension-ref", extension["ref"], "--extension-subject-kind", "image_manifest", "--extension-manifest-digest", extension["digest"], "--extension-config-digest", extension["config"], "--payload-manifest", str(self.out / "payload/manifest.json"), "--runtime-descriptor", str(self.out / "runtime-descriptor.json"), "--evidence", str(self.out / "extension-evidence.json"), "--output", str(self.out / "release-metadata.json")])
        now = datetime.now(timezone.utc)
        release_id = "odoo-" + now.strftime("%Y.%m.%d-") + self.job_id.replace("-", "")
        payload = self.out / "admission-payload.json"
        args = ["python3", str(self.source / "tools/application_release.py"), "--metadata", str(self.out / "release-metadata.json"), "--release-id", release_id, "--built-at", now.isoformat(), "--capability-registry-version", str(self.inputs["capability_registry_version"]), "--schema-epoch", str(self.inputs["schema_epoch"]), "--output", str(payload)]
        for source in self.inputs["upgradeable_from"]:
            args += ["--upgradeable-from", source]
        self.run(args)
        result = json.loads(payload.read_text())
        bundle = self.out / "admission-signature.json"
        self.run(["cosign", "sign-blob", "--yes", "--key", self.key, "--use-signing-config=false", "--tlog-upload=false", "--bundle", str(bundle), str(payload)])
        result["admission_signature"] = self.evidence("admission", bundle)
        write_json(self.out / "application-release.json", result)
        return result


def publish(manifest, job_id, on_retry=lambda: None):
    token = Path(os.environ["CONTROL_LOCAL_RELEASE_PUBLISH_TOKEN_FILE"]).read_text().strip()
    request = urllib.request.Request(os.environ["CONTROL_LOCAL_RELEASE_API_URL"].rstrip("/") + "/internal/v1/application-releases", data=json.dumps(manifest).encode(), headers={"Content-Type": "application/json", "Authorization": "Bearer " + token, "Idempotency-Key": "local-build:" + str(job_id)}, method="POST")
    backoff = 2
    while True:
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                if response.status not in (200, 201, 202):
                    raise RuntimeError("release publication returned an unexpected status")
            return
        except urllib.error.HTTPError as error:
            if error.code < 500 and error.code not in (408, 429):
                raise RuntimeError(f"release publication rejected (HTTP {error.code})") from None
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        # A timeout/5xx can follow a committed publication. Keep the same manifest
        # and idempotency key until the response is known; never rebuild it.
        on_retry()
        time.sleep(backoff)
        backoff = min(backoff * 2, 30)


def main():
    enabled = os.environ.get("CONTROL_LOCAL_RELEASE_BUILDS_ENABLED", "false")
    if enabled == "false":
        print("Local release builds are disabled.", flush=True)
        while True:
            time.sleep(30)
    if enabled != "true" or os.environ.get("CONTROL_DATA_MODE") != "synthetic":
        raise SystemExit("local builds require explicit development enablement")
    import psycopg
    database_url = Path(os.environ["CONTROL_LOCAL_RELEASE_DATABASE_URL_FILE"]).read_text().strip()
    workspace = os.environ["CONTROL_WORKSPACE"]
    with psycopg.connect(database_url, autocommit=True) as connection:
        if not connection.execute("SELECT pg_try_advisory_lock(hashtextextended(%s,0))", ("local-release-builder:" + workspace,)).fetchone()[0]:
            raise SystemExit("another local builder owns this workspace")
        # Interrupted pre-publication jobs fail explicitly. Fully signed manifests
        # can be republished with the original key without rebuilding changed input.
        interrupted = connection.execute("SELECT id FROM control.local_release_builds WHERE workspace=%s AND status IN ('snapshotting','building','checking')", (workspace,)).fetchall()
        for (job_id,) in interrupted:
            path = Path(os.environ["CONTROL_LOCAL_RELEASE_BUILD_ROOT"]) / str(job_id) / "output/application-release.json"
            if path.is_file():
                try:
                    manifest = json.loads(path.read_text())
                    release_id = manifest["release_id"]
                    publish(manifest, job_id, lambda: connection.execute("UPDATE control.local_release_builds SET status='checking',error='Waiting to confirm release registration; retrying the same signed build.',updated_at=now() WHERE id=%s", (job_id,)))
                    connection.execute("UPDATE control.local_release_builds SET status='ready',release_id=%s,error=NULL,updated_at=now() WHERE id=%s", (release_id, job_id))
                except (RuntimeError, ValueError, KeyError, TypeError, OSError) as error:
                    detail = str(error) if isinstance(error, RuntimeError) else "stored build checkpoint could not be read"
                    connection.execute("UPDATE control.local_release_builds SET status='failed',error=%s,updated_at=now() WHERE id=%s", ("Could not resume release registration: " + detail, job_id))
            else:
                connection.execute("UPDATE control.local_release_builds SET status='failed',error='Builder restarted before the signed artifact was complete. Start another build.',updated_at=now() WHERE id=%s", (job_id,))
        while True:
            row = connection.execute("UPDATE control.local_release_builds SET status='snapshotting',updated_at=now() WHERE id=(SELECT id FROM control.local_release_builds WHERE workspace=%s AND status='queued' ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING id", (workspace,)).fetchone()
            if row is None:
                time.sleep(3)
                continue
            job_id = row[0]
            stage = "snapshotting"
            def update(status, **identity):
                nonlocal stage
                stage = status
                connection.execute("UPDATE control.local_release_builds SET status=%s,snapshot_digest=COALESCE(%s,snapshot_digest),base_commit=COALESCE(%s,base_commit),dirty=COALESCE(%s,dirty),updated_at=now() WHERE id=%s", (status, identity.get("snapshot_digest"), identity.get("base_commit"), identity.get("dirty"), job_id))
            try:
                inputs = connection.execute("SELECT control.local_release_build_inputs()").fetchone()[0]
                manifest = Builder(job_id, update, inputs).execute()
                publish(manifest, job_id, lambda: connection.execute("UPDATE control.local_release_builds SET status='checking',error='Waiting to confirm release registration; retrying the same signed build.',updated_at=now() WHERE id=%s", (job_id,)))
                connection.execute("UPDATE control.local_release_builds SET status='ready',release_id=%s,error=NULL,updated_at=now() WHERE id=%s", (manifest["release_id"], job_id))
            except Exception as error:
                # Exception bodies from HTTP tools can contain infrastructure
                # details. Persist a stable message; private local log has detail.
                detail = str(error) if isinstance(error, RuntimeError) else type(error).__name__
                print(f"Local build {job_id} failed during {stage}: {detail}", flush=True)
                connection.execute("UPDATE control.local_release_builds SET status='failed',error=%s,updated_at=now() WHERE id=%s", (f"Local build failed during {stage}: {detail}. See the development builder logs.", job_id))


if __name__ == "__main__":
    main()
