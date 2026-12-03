"""Collect Starlark formatter inputs across Bazel package boundaries."""

_STARLARK_SOURCES = "starlark_sources"

# Parent packages use this fixed target name to collect each child.
# buildifier: disable=unnamed-macro
def starlark_sources():
    """Expose this package's Starlark files and its immediate subpackages' files."""
    package = native.package_name()
    prefix = "//"
    exclude = []
    if package:
        prefix = "%s%s/" % (prefix, package)
    else:
        # Bazel's globber can report the ignored bazel-<workspace> output symlink
        # as a package because its target contains the root BUILD file.
        exclude.append("bazel-*")

    children = native.subpackages(
        include = ["**"],
        exclude = exclude,
        allow_empty = True,
    )
    native.filegroup(
        name = _STARLARK_SOURCES,
        srcs = native.glob([
            "**/*.bzl",
            "**/BUILD.bazel",
            "**/MODULE.bazel",
            "**/REPO.bazel",
        ], allow_empty = True) + [
            prefix + child + ":" + _STARLARK_SOURCES
            for child in children
        ],
        visibility = ["//:__subpackages__"],
    )
