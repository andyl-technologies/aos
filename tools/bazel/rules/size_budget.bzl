"""Build-time byte budget enforcement for compiled artifacts."""

def _size_budget_impl(ctx):
    files = ctx.attr.src[DefaultInfo].files.to_list()
    if len(files) != 1 or files[0].is_directory:
        fail("aos_size_budget src must produce exactly one file: " + str(ctx.attr.src.label))
    if ctx.attr.max_raw_bytes <= 0 and ctx.attr.max_gzip_bytes <= 0:
        fail("aos_size_budget requires max_raw_bytes > 0 or max_gzip_bytes > 0")

    artifact = files[0]
    report = ctx.actions.declare_file(ctx.label.name + ".size-budget.json")

    args = ctx.actions.args()
    args.add(ctx.file._checker)
    args.add("--input", artifact)
    args.add("--output", report)
    args.add("--label", str(ctx.attr.src.label))
    args.add("--max-raw-bytes", str(ctx.attr.max_raw_bytes))
    args.add("--max-gzip-bytes", str(ctx.attr.max_gzip_bytes))

    ctx.actions.run(
        executable = ctx.executable._python,
        arguments = [args],
        inputs = [ctx.file._checker, artifact],
        outputs = [report],
        mnemonic = "AosSizeBudget",
        progress_message = "Checking size budget for %{input}",
    )
    return [DefaultInfo(files = depset([report]))]

_aos_size_budget = rule(
    implementation = _size_budget_impl,
    attrs = {
        "src": attr.label(
            allow_single_file = True,
            mandatory = True,
        ),
        "max_raw_bytes": attr.int(default = 0),
        "max_gzip_bytes": attr.int(default = 0),
        "_python": attr.label(
            default = Label("@aos_tools//:bin/python3"),
            allow_single_file = True,
            executable = True,
            cfg = "exec",
        ),
        "_checker": attr.label(
            default = Label("//tools/bazel/rules:check_size_budget.py"),
            allow_single_file = True,
        ),
    },
)

def aos_size_budget(name, src, max_raw_bytes = 0, max_gzip_bytes = 0, target_compatible_with = None, visibility = None):
    """Fails the build when `src` exceeds its raw or gzip-compressed byte budget."""
    extra = {}
    if target_compatible_with != None:
        extra["target_compatible_with"] = target_compatible_with
    if visibility != None:
        extra["visibility"] = visibility
    _aos_size_budget(
        name = name,
        src = src,
        max_raw_bytes = max_raw_bytes,
        max_gzip_bytes = max_gzip_bytes,
        **extra
    )
