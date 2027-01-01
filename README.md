# Faultline required business gate

Composite runner-host Action. It verifies an independently reviewed SHA-256 and exact native platform before running the pinned CLI. It preserves the actual policy gate exit status, validates its structured decision, and retains only sanitized decision JSON, Markdown and JUnit (or a fixed runner error status). A successful exporter cannot override a failing, invalid, canceled or incomplete decision. An output failure makes a previously passing step fail.

Use Python 3.12 on the runner host. The handler uses bounded standard-library operations and no shell interpolation of Action inputs. The trusted policy must point to a fresh isolated service on literal loopback. A runner-host service container should publish the approved HTTP port to the runner's loopback; keep database readiness, consumer readiness and job-owned teardown in the caller's workflow. Do not run untrusted PR-supplied policies or checksums. The Action does not install globally or start services.

Local prepublication use with the Action directory copied beside the consumer workflow:

```yaml
- uses: ./faultline-action
  with:
    version: 0.3.0
    platform: linux/amd64
    sha256: ${{ steps.reviewed-pin.outputs.sha256 }}
    local-binary: ${{ runner.temp }}/approved/faultline
    policy: ${{ runner.temp }}/reviewed/policy.json
    artifact-dir: faultline-artifacts
```

The pinned binary must be native and the checksum must cover that exact binary. The runner also accepts a pinned local archive (`archive`) or, for an approved stable release only, the explicit version and independently trusted archive SHA-256. No `latest` fallback exists. The published download path is formed from the exact stable release tag and architecture, with only approved HTTPS release-asset redirects. No candidate download reference is advertised as live.

Upload the fresh workspace-relative artifact directory in an always-run caller step using a pinned upload-artifact action and short retention. The Action emits `status`, `exit-code` (gate result), `wrapper-exit-code`, and `artifact-path`; if no validated decision exists, status is ERROR (or CANCELED), with the nonzero gate/setup result preserved. Retain private policy/source files only in the trusted job's private workspace, never in uploaded artifacts.

`consumer-workflow.yml.example` is inert and demonstrates a caller-owned synthetic service with readiness deadline and teardown. For a real PostgreSQL consumer, reuse the independent team fixture and runner preparation or provide an equivalently isolated private service and policy. The workflow is an example; the hosted qualification exercises the composite and wrapper on an owned synthetic fixture. Verify any dedicated remote Action ref before using it.

A separate Marketplace export is generated from the canonical source using `distribution/export_action.py`. GitHub currently requires a public repository whose root contains one Action metadata file and only the files needed for the Action; verify name availability and terms before any publication. Do not refer to a nonexistent external Action repository or tag. See [GitHub Marketplace requirements](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace), [composite metadata](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax) and [runner-host service containers](https://docs.github.com/en/actions/tutorials/use-containerized-services/use-docker-service-containers).
