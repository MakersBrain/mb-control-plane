# Local development releases

Development workspaces expose **Build locally** on Platform → Releases. It builds
the host's `mb-odoo-addons` working tree, including uncommitted and new source
files. The source is frozen before Docker starts; the build record shows its
digest and base Git commit. Later edits require another build.

A successful build is added as a release and checked automatically. Deploying it
still requires confirmation on the release page. The build does not update the
running application by itself.

**Release added** means the build and publication finished. **Waiting for checks**
means readiness work is queued; **Checking** means that work is running. Readiness
verifies signatures, the OCI subject-to-platform-to-config digest chain, and the
runtime before offering deployment. Docker installations without an image
descriptor run the exact platform manifest pinned by the signed release.

`make up-workspace WORKSPACE=dev1` configures the runner, local OCI registry and
workspace signing key. Keys, registry data and build snapshots survive rebuilds.
The registry uses a loopback port derived from the workspace API port minus 3000.
The runner and release worker share its network namespace so immutable image
references also work for the host Docker daemon. The API has no Docker socket.

Local builds require `CONTROL_LOCAL_RELEASE_BUILDS_ENABLED=true` and
`CONTROL_DATA_MODE=synthetic`. Only the configured workspace's loopback registry
namespace and public key receive development trust. Production retains GitHub
certificate verification. Never copy development signing keys into production.

Failed build details remain in
`deploy/workspaces/dev1/runtime/local-release/builds/<request-id>/build.log`.
The page reports bounded stage errors. A runner restart marks incomplete builds
failed; fully signed artifacts retry publication with the same command key.
Do not delete snapshots while their builds or publication retries are active.

GitHub build selection and workflow dispatch are independent of local builds.
They become available when the optional Infisical secret
`dev /application/CONTROL_RELEASE_GITHUB_TOKEN` is exported and the workspace
rebuilt. Use a fine-grained credential limited to `MakersBrain/mb-odoo-addons`,
Actions read/write and Contents read. The repository's updated `release.yml`
must be on `main`; older builds without `application-release-<sha>` cannot be
imported. Local builds do not require this credential.
