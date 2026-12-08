"""Wire AutoValue annotation-processor support deps into Bazel 7's Maven BUILD.

The source-built AutoValue processor loads support classes at execution time,
but rules_jvm_external omits those dependencies.
"""

import pathlib
import sys


def main():
    build_file = pathlib.Path(sys.argv[1])
    contents = build_file.read_text()
    target = 'jvm_import(\n\tname = "com_google_auto_value_auto_value",'
    assert contents.count(target) == 1
    start = contents.index(target)
    end = contents.index("\n)\n", start) + 3
    rule = contents[start:end]
    assert rule.count("deps = [\n\t],") == 1
    dependencies = (
        "deps = [\n"
        '\t\t":aos_processor_support",\n'
        '\t\t":com_google_auto_auto_common",\n'
        '\t\t":com_google_auto_service_auto_service_annotations",\n'
        '\t\t":com_google_auto_value_auto_value_annotations",\n'
        '\t\t":com_google_guava_guava",\n'
        "\t],"
    )
    rule = rule.replace("deps = [\n\t],", dependencies)
    contents = contents[:start] + rule + contents[end:]
    contents += '\njava_import(name = "aos_processor_support", '
    contents += 'jars = ["aos-incap.jar", "aos-escapevelocity.jar"])\n'
    build_file.write_text(contents)


if __name__ == "__main__":
    main()
