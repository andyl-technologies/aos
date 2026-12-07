"""Replace yq usage in Envoy's bazel/repo.bzl with static dummy CI metadata."""

import sys

with open(sys.argv[1], "r") as f:
    content = f.read()

old_block = """    json_result = repository_ctx.execute([
        repository_ctx.path(repository_ctx.attr.yq),
        repository_ctx.path(repository_ctx.attr.envoy_ci_config),
        "-ojson",
    ])
    if json_result.return_code != 0:
        fail("yq failed: {}".format(json_result.stderr))
    repository_ctx.file("ci-config.json", json_result.stdout)
    config_data = json.decode(repository_ctx.read("ci-config.json"))"""

# Provide dummy container data — not needed for building from source
new_block = """    # AOS: skip yq (pre-built binary incompatible with Nix sandbox).
    # Provide dummy CI container config — not needed for source builds.
    config_data = {"build-image": {"repo": "envoyproxy/envoy-build-ubuntu", "repo-gcr": "envoyproxy/envoy-build-ubuntu", "sha": "dummy", "sha-gcc": "dummy", "sha-mobile": "dummy", "sha-worker": "dummy", "tag": "dummy"}}"""

content = content.replace(old_block, new_block)

# Also remove the yq attr from _envoy_repo since it's no longer needed
content = content.replace('"yq": attr.label(default = "@yq"),', "")

with open(sys.argv[1], "w") as f:
    f.write(content)
