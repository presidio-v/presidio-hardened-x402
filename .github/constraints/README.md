# Hash-pinned release toolchains

These `*.txt` files are `--require-hashes` lockfiles for the standalone tools that
`publish.yml` installs with `pip`. Pinning by hash stops a compromised or hijacked
package on the index from substituting the build backend, the metadata checker or
the SBOM generator in the job that builds and attests the release, and satisfies
the OpenSSF Scorecard **Pinned-Dependencies** check.

| File | Tools | Used by |
|---|---|---|
| `release-build.txt` | pip, build, hatchling | `publish.yml` (build) |
| `twine.txt` | twine | `publish.yml` (metadata check) |
| `cyclonedx.txt` | cyclonedx-bom | `publish.yml` (SBOM) |

## Regenerate

```bash
cd .github/constraints
for base in release-build twine cyclonedx; do
  uv pip compile --generate-hashes --universal --python-version 3.12 \
    --annotation-style=line "$base.in" -o "$base.txt"
done
```

Bump a tool by editing the matching `*.in` (or just re-running the loop for the
latest versions). Keep `release-build.in` in step with `[build-system] requires`
in `pyproject.toml`, and `--python-version` with the `python-version` the publish
workflow sets up.
