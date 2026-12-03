"""Compiles hermetic eBPF C objects using AOS-built Clang and llvm-strip."""

load(":license.bzl", "license_tags")

def _aos_bpf_object_impl(ctx):
    if ctx.target_platform_has_constraint(ctx.attr._x86_64[platform_common.ConstraintValueInfo]):
        target_arch = "x86"
    elif ctx.target_platform_has_constraint(ctx.attr._aarch64[platform_common.ConstraintValueInfo]):
        target_arch = "arm64"
    else:
        fail("aos_bpf_object: unsupported target CPU architecture")

    output = ctx.outputs.out
    args = ctx.actions.args()
    args.add(target_arch)
    args.add(ctx.file.src)
    args.add(output)
    args.add_all(ctx.attr.copts)

    ctx.actions.run(
        executable = ctx.executable._compiler,
        arguments = [args],
        inputs = depset(
            [ctx.file.src],
            transitive = [ctx.attr._headers.files],
        ),
        outputs = [output],
        mnemonic = "AosBpfCompile",
        progress_message = "Compiling eBPF object %{output}",
    )
    return [DefaultInfo(files = depset([output]))]

_aos_bpf_object = rule(
    implementation = _aos_bpf_object_impl,
    attrs = {
        "src": attr.label(
            allow_single_file = [".c"],
            mandatory = True,
        ),
        "out": attr.output(mandatory = True),
        "copts": attr.string_list(default = []),
        "_compiler": attr.label(
            default = Label("@aos_bpf_tools//:bin/compile-bpf"),
            allow_single_file = True,
            executable = True,
            cfg = "exec",
        ),
        "_headers": attr.label(
            default = Label("@aos_bpf_tools//:bpf_headers"),
        ),
        "_x86_64": attr.label(
            default = Label("@platforms//cpu:x86_64"),
        ),
        "_aarch64": attr.label(
            default = Label("@platforms//cpu:aarch64"),
        ),
    },
)

def aos_bpf_object(name, src, out = None, copts = [], license_domain = "apache-host", tags = [], visibility = None):
    """Compiles a single CO-RE eBPF `.bpf.c` source into a stripped `.bpf.o` ELF object."""
    _aos_bpf_object(
        name = name,
        src = src,
        out = out or (name + ".bpf.o"),
        copts = copts,
        tags = license_tags(tags, license_domain),
        visibility = visibility,
    )
