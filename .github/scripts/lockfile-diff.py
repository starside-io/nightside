# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Lockfile diff for dependency review (docs/design/repo-layout.md).

    python3 .github/scripts/lockfile-diff.py BASE HEAD

Compares Cargo.lock and pnpm-lock.yaml between two git revisions and prints
what changed, as Markdown, to standard output and to $GITHUB_STEP_SUMMARY
when it is set:

- Cargo.lock: packages added, removed and changed (same name, other
  versions, or a git or path source).
- pnpm-lock.yaml: importers whose entries changed, and package keys added
  and removed.

A lockfile change alone never fails. The script exits 1 only when a
lockfile brings in a package name it did not hold before and no manifest of
that ecosystem changed (Cargo.toml for Cargo.lock; package.json or
pnpm-workspace.yaml for pnpm-lock.yaml), so the new dependency cannot be
traced to a change a reviewer can see. Standard library only.
"""

import os
import re
import subprocess
import sys


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def show(rev, path):
    """The file at rev, or "" if it does not exist there."""
    result = subprocess.run(
        ["git", "show", f"{rev}:{path}"], capture_output=True, text=True
    )
    return result.stdout if result.returncode == 0 else ""


def cargo_versions(text):
    """{name: [version (source), ...]} from the [[package]] tables of Cargo.lock."""
    packages = {}
    for block in text.split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(name|version|source) = "([^"]*)"', block, re.M))
        entry = fields["version"]
        if "source" in fields and not fields["source"].startswith("registry+"):
            entry += f" ({fields['source']})"
        packages.setdefault(fields["name"], []).append(entry)
    return {name: sorted(versions) for name, versions in packages.items()}


def pnpm_sections(text):
    """The importers ({path: block text}) and package keys of pnpm-lock.yaml."""
    importers, packages, section, current = {}, set(), None, None
    for line in text.splitlines():
        if re.match(r"^\S", line):
            section, current = line.rstrip(":"), None
            continue
        if section == "importers":
            m = re.match(r"^  (\S.*?):(?: \{\})?$", line)
            if m:
                current = m.group(1).strip("'")
                importers[current] = ""
            elif current is not None and line.strip():
                importers[current] += line + "\n"
        elif section == "packages":
            m = re.match(r"^  (\S.*?):(?: \{\})?$", line)
            if m:
                packages.add(m.group(1).strip("'"))
    return importers, packages


def package_name(key):
    """'@scope/name@1.2.3' -> '@scope/name'."""
    return key[: key.rindex("@")] if "@" in key[1:] else key


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: lockfile-diff.py BASE HEAD")
    base, head = sys.argv[1], sys.argv[2]
    changed = [p for p in git("diff", "--name-only", base, head).splitlines() if p]
    out = [f"## Lockfile diff ({git('rev-parse', '--short', base).strip()} to "
           f"{git('rev-parse', '--short', head).strip()})", ""]
    problems = []

    if "Cargo.lock" in changed:
        old = cargo_versions(show(base, "Cargo.lock"))
        new = cargo_versions(show(head, "Cargo.lock"))
        added = sorted(set(new) - set(old))
        removed = sorted(set(old) - set(new))
        moved = sorted(n for n in set(new) & set(old) if new[n] != old[n])
        out.append("### Cargo.lock")
        if added:
            out.append("Added:")
            out.extend(f"- `{n} {', '.join(new[n])}`" for n in added)
        if removed:
            out.append("Removed:")
            out.extend(f"- `{n} {', '.join(old[n])}`" for n in removed)
        if moved:
            out.append("Changed:")
            out.extend(f"- `{n}` {', '.join(old[n])} to {', '.join(new[n])}" for n in moved)
        if not (added or removed or moved):
            out.append("No package added, removed or changed (metadata only).")
        out.append("")
        fresh = added
        manifests = [p for p in changed if p == "Cargo.toml" or p.endswith("/Cargo.toml")]
        if fresh and not manifests:
            problems.append(
                f"Cargo.lock adds {', '.join(fresh)} but no Cargo.toml changed"
            )

    if "pnpm-lock.yaml" in changed:
        old_imp, old_pkg = pnpm_sections(show(base, "pnpm-lock.yaml"))
        new_imp, new_pkg = pnpm_sections(show(head, "pnpm-lock.yaml"))
        importers = sorted(
            k for k in set(old_imp) | set(new_imp) if old_imp.get(k) != new_imp.get(k)
        )
        added = sorted(new_pkg - old_pkg)
        removed = sorted(old_pkg - new_pkg)
        out.append("### pnpm-lock.yaml")
        for title, keys in (("Importers changed", importers), ("Packages added", added),
                            ("Packages removed", removed)):
            if keys:
                out.append(f"{title}:")
                out.extend(f"- `{k}`" for k in keys)
        if not (importers or added or removed):
            out.append("No importer or package key changed (snapshots or settings only).")
        out.append("")
        fresh = sorted({package_name(k) for k in new_pkg} - {package_name(k) for k in old_pkg})
        manifests = [p for p in changed if p.endswith("package.json") or p == "pnpm-workspace.yaml"]
        if fresh and not manifests:
            problems.append(
                f"pnpm-lock.yaml adds {', '.join(fresh)} but no package.json changed"
            )

    if "Cargo.lock" not in changed and "pnpm-lock.yaml" not in changed:
        out.append("No lockfile changed.")
        out.append("")
    for problem in problems:
        out.append(f"**Not traceable to a manifest change:** {problem}.")
    text = "\n".join(out) + "\n"
    sys.stdout.write(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
