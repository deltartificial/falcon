"""Rewrite the @memcpy aliasing checks of the emitted C for CBMC.

Zig checks that the two ranges of a @memcpy do not overlap by comparing the end of each with the
start of the other. In C, and in CBMC, comparing pointers into distinct objects is not defined:
CBMC reports it and lets the comparison take any value, so the check could seem to fire for two
distinct buffers. Distinct objects never overlap, so each comparison is made true unless both
pointers point into the same object, where it is kept as is:

    a = p >= q;  ->  a = !__CPROVER_same_object(p, q) || p >= q;

Every check is rewritten, or this fails.
"""

import re
import sys

def comparison(name):
    cast = r"(?:\(void\*\))?"
    return rf"(?P<{name}>\w+) = {cast}(?P<{name}_left>&?\w+) >= {cast}(?P<{name}_right>&?\w+);"


CHECK = re.compile(
    r"(?P<indent>[ \t]*)" + comparison("first") + r"\n"
    r"(?P<indent2>[ \t]*)" + comparison("second") + r"\n"
    r"(?P<rest>[ \t]*(?P=second) = (?P=first) \| (?P=second);\n"
    r"[ \t]*if \((?P=second)\) \{\n[ \t]*goto \w+;\n[ \t]*\}\n"
    r"[ \t]*entry_panic_memcpyAlias__\d+\(\);)"
)


def rewritten(match, name):
    target, left, right = match.group(name), match.group(name + "_left"), match.group(name + "_right")
    return f"{target} = !__CPROVER_same_object({left}, {right}) || (void *){left} >= (void *){right};"


def rewrite(match):
    return (
        match.group("indent") + rewritten(match, "first") + "\n"
        + match.group("indent2") + rewritten(match, "second") + "\n"
        + match.group("rest")
    )


def main(path):
    with open(path) as source:
        text = source.read()
    checks = len(re.findall(r"entry_panic_memcpyAlias__\d+\(\);", text))
    text, rewritten = CHECK.subn(rewrite, text)
    if rewritten != checks:
        sys.exit(f"{path}: {rewritten} of {checks} @memcpy aliasing checks rewritten")
    with open(path, "w") as out:
        out.write(text)


if __name__ == "__main__":
    main(sys.argv[1])
