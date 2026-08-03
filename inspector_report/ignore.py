"""CVE ignore list handling."""


def parse_ignore_file(path):
    """Parse an ignore-list file into {cve_id: reason}.

    Format: one CVE ID per line. Anything after '#' is treated as the reason
    (or a comment when the line starts with '#'). Blank lines are skipped.
    """
    ignore = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "#" in line:
                cve, reason = line.split("#", 1)
                cve = cve.strip()
                reason = reason.strip()
            else:
                cve = line
                reason = ""
            if cve:
                ignore[cve] = reason
    return ignore


def build_ignore_map(ignore_file=None, ignore_cves=()):
    """Combine an ignore file and inline CVE IDs into {cve_id: reason}.

    File entries win: an inline --ignore-cve that duplicates a file entry must not
    blank out the file's reason.
    """
    ignore = {}
    if ignore_file:
        ignore.update(parse_ignore_file(ignore_file))
    for cve in ignore_cves or []:
        ignore.setdefault(cve, "")
    return ignore


def partition_by_ignore(findings, ignore_map):
    """Split normalized findings into (active, ignored) by CVE membership.

    Comparison is case-insensitive. Ignored findings get an 'ignore_reason' key
    copied from ignore_map. Returns shallow copies so callers don't mutate.
    """
    if not ignore_map:
        return list(findings), []
    upper_map = {k.upper(): v for k, v in ignore_map.items()}
    active, ignored = [], []
    for f in findings:
        cve = (f.get("vulnerability_id") or "").upper()
        if cve and cve in upper_map:
            entry = dict(f)
            entry["ignore_reason"] = upper_map[cve]
            ignored.append(entry)
        else:
            active.append(f)
    return active, ignored
