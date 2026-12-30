#!/usr/bin/env python3
"""
linux_firewall.py: firewalld policy audit and reconciliation for RHEL 9.

Eighth tool in the family (linux-audit, linux-harden, linux-diskspace,
linux-patch, linux-certs, linux-users, linux-drift). Reuses ssh_exec.py and
xlsx_safe.py.

You describe what each host is allowed to expose in a declarative policy file.
linux-firewall reads the effective firewalld ruleset, diffs it against the
policy, and can reconcile the difference with per-host confirmation.

    discover   read the effective ruleset, diff against policy, write a plan
               (JSON) and a report (xlsx). Changes nothing.

    apply      reconcile firewalld with the plan, RE-VALIDATING against the live
               ruleset first, one change at a time, then --reload and verify.

    report     re-render a plan to xlsx (no SSH).

Backends
--------
firewalld is the primary backend and the only one apply supports. On a host
without firewalld (or with --backend nftables) discover falls back to dumping
the nftables ruleset for visibility; it does not diff or reconcile that.

Safety
------
  * SSH lockout guard: a change that would remove the ssh service, the control SSH
    port or the port this session came in through is blocked unless --force. This is the firewall analogue of
    linux-harden's password-auth warning.
  * A host with no policy entry (and no defaults) is treated as unmanaged: its
    extra rules are reported but never proposed for removal.
  * apply re-reads the live ruleset and acts only on changes that are in the plan
    and still needed. Anything new since the plan is listed, not applied.
    Permanent changes are written, then reloaded, then verified.

Policy and plan files describe your network exposure. Keep them out of version
control (see .gitignore).
"""

import argparse
import datetime as _dt
import json
import os
import re
import stat
import sys

from ssh_exec import SSHConfig, host_label, parse_hosts, run_fleet, run_one

__version__ = "1.1.0"
BUILD = "2026-12-30.1.1.0"

PLAN_SCHEMA = "linux-firewall.rule-plan"
RESULT_SCHEMA = "linux-firewall.apply-result"
SCHEMA_VERSION = "1.1"

EXIT_OK, EXIT_USAGE, EXIT_INCOMPLETE, EXIT_INTERRUPTED = 0, 2, 3, 130

DEFAULT_SSH_PORT = "22/tcp"
NFT_LIMIT = 200000          # characters of an nftables ruleset kept in the plan


# ---------------------------------------------------------------------------
# Policy loading (pure)
# ---------------------------------------------------------------------------

def load_policy(path):
    """Load a JSON or YAML policy file. YAML needs PyYAML installed."""
    with open(path) as fh:
        text = fh.read()
    if path.endswith((".yaml", ".yml")):
        try:
            import yaml
        except ImportError:
            raise ValueError("%s is YAML but PyYAML is not installed; install "
                             "PyYAML or use a JSON policy" % path)
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise ValueError("%s is not valid YAML: %s" % (path, e))
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(data, dict):
        raise ValueError("policy must be a mapping at the top level")
    try:
        check_policy(data)
    except ValueError as e:
        raise ValueError("%s: %s" % (path, e))
    return data


def _mapping(value, where, keys=None):
    """`value` as a dict; keys that start with "_" are comments."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("%s must be a mapping" % where)
    out = {str(k): v for k, v in value.items() if not str(k).startswith("_")}
    for k in out:
        if keys and k not in keys:
            raise ValueError("%s: unknown key %r (expected %s)"
                             % (where, k, ", ".join(keys)))
    return out


def check_policy(policy):
    """Raise ValueError for anything that would not mean what it says.

    A typo here would otherwise close a port, so nothing is guessed.
    """
    top = _mapping(policy, "policy", ("groups", "hosts", "defaults"))
    groups = _mapping(top.get("groups"), "groups")
    rules = ("allow_services", "allow_ports")
    specs = [("group %s" % n, s, rules) for n, s in groups.items()]
    specs += [("host %s" % n, s, rules + ("group",))
              for n, s in _mapping(top.get("hosts"), "hosts").items()]
    specs.append(("defaults", top.get("defaults"), rules))
    for where, spec, keys in specs:
        spec = _mapping(spec, where, keys)
        for key in rules:
            items = spec.get(key)
            if items is not None and not isinstance(items, list):
                raise ValueError("%s: %s must be a list" % (where, key))
            for item in items or []:
                if key == "allow_ports":
                    good = not isinstance(item, (bool, float)) and _is_port(_norm_port(item))
                else:
                    good = isinstance(item, str) and re.fullmatch(
                        r"[A-Za-z0-9_][A-Za-z0-9_.-]*", item)
                if not good:
                    raise ValueError("%s: %s: %r is not valid" % (where, key, item))
        if spec.get("group") and spec["group"] not in groups:
            raise ValueError("%s references unknown group %r" % (where, spec["group"]))


def _is_port(p):
    m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?/(tcp|udp|sctp|dccp)", p)
    return bool(m) and int(m.group(1)) <= int(m.group(2) or m.group(1)) < 65536


def effective_policy(policy, host):
    """Merged (allowed_services, allowed_ports, managed) for one host.

    managed is False when the host has no entry and no defaults exist (an empty
    `defaults` counts as none), so we never propose removing rules from a host the
    policy says nothing about.
    """
    groups = policy.get("groups") or {}
    hosts = policy.get("hosts") or {}
    defaults = policy.get("defaults")
    if host not in hosts:
        host = bare_host(host)      # policy names hosts, not user@host:port

    services, ports = set(), set()

    def merge(spec):
        if not spec:
            return
        services.update(spec.get("allow_services") or [])
        ports.update(_norm_port(p) for p in (spec.get("allow_ports") or []))

    merge(defaults)
    hspec = hosts.get(host) or {}
    gname = hspec.get("group")
    if gname:
        if gname not in groups:
            raise ValueError("host %s references unknown group %r" % (host, gname))
        merge(groups[gname])
    merge(hspec)

    managed = (host in hosts) or bool(defaults)
    return services, ports, managed


def bare_host(label):
    """'user@web01:2222' -> 'web01' (same rules as ssh_exec.parse_hosts)."""
    name = label.split("@", 1)[-1]
    m = re.match(r"^\[([^]]+)\](?::\d+)?$", name)
    if m:
        return m.group(1)
    m = re.match(r"^([^:]*):\d+$", name)
    return m.group(1) if m else name


def ssh_port_arg(value):
    """argparse type: '2222' or '2222/tcp' -> '2222/tcp', reject the rest."""
    port = _norm_port(value)
    if not re.fullmatch(r"\d{1,5}/tcp", port) or not 0 < int(port[:-4]) < 65536:
        raise argparse.ArgumentTypeError("expected PORT or PORT/tcp, got %r" % value)
    return port


def port_covers(rule, port):
    """True when a firewalld port rule ('20-30/tcp') includes port ('22/tcp')."""
    m = re.fullmatch(r"(\d+)(?:-(\d+))?/(\w+)", rule)
    number, _, proto = port.partition("/")
    return bool(m and m.group(3) == proto
                and int(m.group(1)) <= int(number) <= int(m.group(2) or m.group(1)))


def covered(port, rules):
    """True when one of `rules` includes all of `port`, which may be a range.
    firewalld merges overlapping ranges, so the exact rule may not be listed."""
    m = re.fullmatch(r"(\d+)(?:-(\d+))?/(\w+)", port)
    return bool(m) and any(
        port_covers(r, "%s/%s" % (m.group(1), m.group(3)))
        and port_covers(r, "%s/%s" % (m.group(2) or m.group(1), m.group(3)))
        for r in rules)


def _norm_port(p):
    """Normalise '8443' -> '8443/tcp', keep '53/udp'."""
    p = str(p).strip()
    return p if "/" in p else p + "/tcp"


# ---------------------------------------------------------------------------
# Remote collector
# ---------------------------------------------------------------------------

def build_discover_script(force_nft):
    force = "1" if force_nft else "0"
    tmpl = r"""
set -u
export LC_ALL=C
FORCE_NFT=__FORCE_NFT__
echo "===FACTS==="
echo "hostname=$(hostname -f 2>/dev/null || hostname)"
echo "distro=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || echo unknown)"

# The port sshd was reached on, for the lockout guard. sudo drops
# SSH_CONNECTION, so it is looked up in the parent processes.
pid=$$
while [ "${pid:-0}" -gt 1 ]; do
  port=$(tr '\0' '\n' 2>/dev/null <"/proc/$pid/environ" | sed -n 's/^SSH_CONNECTION=.* \([0-9][0-9]*\)$/\1/p')
  if [ -n "$port" ]; then echo "session_port=$port"; break; fi
  pid=$(sed -n 's/^PPid:[^0-9]*//p' "/proc/$pid/status" 2>/dev/null)
done 2>/dev/null

fw_state=absent
if command -v firewall-cmd >/dev/null 2>&1; then
  firewall-cmd --state >/dev/null 2>&1
  case $? in
    0) fw_state=running ;;
    252) fw_state=notrunning ;;      # its own code; anything else is a failure
    *) fw_state=unknown ;;
  esac
fi
echo "firewalld=$fw_state"

# An empty answer and a failed query must not look the same.
ask() {   # label, then the firewall-cmd arguments
  label=$1; shift
  if val=$(firewall-cmd "$@" 2>/dev/null); then echo "$label|$val"
  else echo "error|firewall-cmd $*: $(firewall-cmd "$@" 2>&1 >/dev/null | head -n 1)"; fi
}

if [ "$FORCE_NFT" = 1 ] || [ "$fw_state" = absent ] || [ "$fw_state" = notrunning ]; then
  if command -v nft >/dev/null 2>&1; then
    echo "backend=nftables"
    echo "===NFT==="
    if rules=$(nft list ruleset 2>/dev/null); then printf '%s\n' "$rules"
    else
      echo "===PROBLEMS==="
      echo "nft list ruleset: $(nft list ruleset 2>&1 >/dev/null | head -n 1)"
    fi
  else
    echo "backend=none"
    echo "===PROBLEMS==="
    echo "nft is not installed, so the rules could not be read"
  fi
elif [ "$fw_state" = unknown ]; then
  echo "backend=firewalld"
  echo "===RUNTIME==="
  echo "error|firewall-cmd --state: $(firewall-cmd --state 2>&1 | head -n 1)"
else
  echo "backend=firewalld"
  Z="$(firewall-cmd --get-default-zone 2>/dev/null)"
  echo "default_zone=$Z"
  # a zone name starts the line, its interfaces and sources are indented
  echo "active_zones=$(firewall-cmd --get-active-zones 2>/dev/null | awk '/^[^ \t]/{print $1}' | tr '\n' ' ')"
  echo "===RUNTIME==="
  [ -n "$Z" ] || echo "error|firewall-cmd gave no default zone"
  ask services --zone="$Z" --list-services
  ask ports --zone="$Z" --list-ports
  echo "===PERMANENT==="
  ask services --permanent --zone="$Z" --list-services
  ask ports --permanent --zone="$Z" --list-ports
fi
echo "===END==="
"""
    return tmpl.replace("__FORCE_NFT__", force)


def _reload_guard(ssh_ports):
    """Shell test: true when a reload would close SSH.

    `firewall-cmd --reload` discards runtime-only rules, so SSH access that is
    open now but missing from the permanent config would be lost.
    """
    checks = ['firewall-cmd %s--zone="$Z" --query-service=ssh >/dev/null 2>&1']
    for ssh_port in ssh_ports:
        number, _, proto = ssh_port.partition("/")
        checks.append(
            'firewall-cmd %s--zone="$Z" --list-ports 2>/dev/null | '
            "tr ' ' '\\n' | awk -F/ -v p=" + number + " -v t=" + proto +
            """ '$2==t{n=split($1,r,"-"); if(p>=r[1]+0 && p<=r[n]+0) f=1} """
            "END{exit !f}'")
    return " || ".join("{ %s && ! { %s; }; }" % (c % "", c % "--permanent ")
                       for c in checks)


def build_apply_script(zone, add_services, remove_services, add_ports,
                       remove_ports, ssh_ports=()):
    """ssh_ports arm the reload guard; none (--force) disable it."""
    lines = ["set -u", 'echo "===APPLY==="', 'Z=%s' % _shquote(zone)]
    for s in add_services:
        lines.append(_fw("--add-service=%s" % s, "add service %s" % s))
    for s in remove_services:
        lines.append(_fw("--remove-service=%s" % s, "remove service %s" % s))
    for p in add_ports:
        lines.append(_fw("--add-port=%s" % p, "add port %s" % p))
    for p in remove_ports:
        lines.append(_fw("--remove-port=%s" % p, "remove port %s" % p))
    reload = ('if firewall-cmd --reload >/dev/null 2>&1; '
              'then echo "reload|ok"; else echo "reload|fail"; fi')
    if ssh_ports:
        reload = ('if %s; then echo "reload|refused"; else %s; fi'
                  % (_reload_guard(ssh_ports), reload))
    lines.append(reload)
    # verify: emit the resulting runtime set
    lines.append('echo "verify_services|$(firewall-cmd --zone="$Z" --list-services 2>/dev/null)"')
    lines.append('echo "verify_ports|$(firewall-cmd --zone="$Z" --list-ports 2>/dev/null)"')
    lines.append('echo "===END==="')
    return "\n".join(lines) + "\n"


def _fw(op, label):
    # permanent change; report ok/fail per rule
    return ('if firewall-cmd --permanent --zone="$Z" %s >/dev/null 2>&1; '
            'then st=ok; else st=fail; fi; printf "%%s|%%s\\n" %s "$st"'
            % (_shquote(op), _shquote(label)))


def _shquote(s):
    if re.fullmatch(r"[A-Za-z0-9._/:-]+", s or ""):
        return s
    return "'" + str(s).replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Parsing (pure)
# ---------------------------------------------------------------------------

def split_sections(stdout):
    out, cur = {}, None
    for line in stdout.split("\n"):     # splitlines() also breaks on \f, U+0085...
        s = line.strip()
        m = re.match(r"^===([A-Z]+)===$", s)
        if m:
            cur = m.group(1)
            out.setdefault(cur, [])
            continue
        if cur is not None:
            out[cur].append(line)
    return out


def parse_facts(lines):
    d = {}
    for line in lines:
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip()
    return d


def parse_rule_block(lines):
    """'services|a b c' / 'ports|22/tcp 80/tcp' -> (services set, ports set)."""
    services, ports = set(), set()
    for line in lines:
        if "|" not in line:
            continue
        key, val = line.split("|", 1)
        toks = set(val.split())
        if key.strip() == "services":
            services = toks
        elif key.strip() == "ports":
            ports = {_norm_port(p) for p in toks}
    return services, ports


# ---------------------------------------------------------------------------
# Diff / lockout guard (pure)
# ---------------------------------------------------------------------------

def compute_changes(allowed_s, allowed_p, runtime_s, runtime_p,
                    permanent_s, permanent_p, ssh_ports, force):
    """apply edits the permanent config and reloads, so both sides count: a rule
    missing from permanent vanishes on reload, one only in permanent appears."""
    add_s = sorted(allowed_s - (runtime_s & permanent_s))
    add_p = sorted(p for p in allowed_p if not (covered(p, runtime_p & allowed_p)
                                                and covered(p, permanent_p & allowed_p)))
    rem_s = sorted((runtime_s | permanent_s) - allowed_s)
    rem_p = sorted((runtime_p | permanent_p) - allowed_p)

    blocked = []
    if not force:
        if "ssh" in rem_s:
            rem_s = [s for s in rem_s if s != "ssh"]
            blocked.append({"type": "service", "name": "ssh",
                            "reason": "would remove SSH access (use --force)"})
        for p in [p for p in rem_p
                  if any(port_covers(p, own) for own in ssh_ports)]:
            rem_p.remove(p)
            blocked.append({"type": "port", "name": p,
                            "reason": "would remove the control SSH port (use --force)"})
    return {"add_services": add_s, "remove_services": rem_s,
            "add_ports": add_p, "remove_ports": rem_p, "blocked": blocked}


def runtime_vs_permanent(rt_s, rt_p, pm_s, pm_p):
    out = []
    for name in sorted(rt_s ^ pm_s):
        out.append({"type": "service", "name": name,
                    "runtime": name in rt_s, "permanent": name in pm_s})
    for name in sorted(rt_p ^ pm_p):
        out.append({"type": "port", "name": name,
                    "runtime": name in rt_p, "permanent": name in pm_p})
    return out


def change_count(ch):
    return (len(ch["add_services"]) + len(ch["remove_services"])
            + len(ch["add_ports"]) + len(ch["remove_ports"]))


# ---------------------------------------------------------------------------
# Host record / plan
# ---------------------------------------------------------------------------

def guarded_ports(ssh_port, facts, host_port=None):
    """The ports the lockout guard protects on one host: the configured one, and
    the one sshd was reached on. The host cannot always tell the latter; then it is
    the port the connection was made to."""
    own = facts.get("session_port") or str(host_port or "")
    ports = {ssh_port}
    if own.isdigit() and 0 < int(own) < 65536:
        ports.add("%d/tcp" % int(own))
    return sorted(ports)


def host_record(res, policy, ssh_port, force, host_port=None):
    def failed(error):
        return {"host": res.host, "reachable": False, "error": error,
                "facts": {}, "backend": None, "managed": False,
                "changes": {}, "counts": {"changes": 0, "drift_rt_perm": 0}}

    if not res.ok:
        return failed(res.error)
    sec = split_sections(res.stdout)
    if "END" not in sec:
        return failed("the output was cut off")
    errors = [line.split("|", 1)[1].strip()
              for line in sec.get("RUNTIME", []) + sec.get("PERMANENT", [])
              if line.startswith("error|")]
    if errors:
        # No rules here would read as "nothing is open". It is unknown.
        return failed("the rules could not be read: %s" % "; ".join(errors))
    facts = parse_facts(sec.get("FACTS", []))
    backend = facts.get("backend", "unknown")
    rec = {
        "host": res.host,
        "hostname": facts.get("hostname") or res.host,
        "reachable": True, "error": None, "facts": facts,
        "backend": backend, "default_zone": facts.get("default_zone", ""),
        "problems": [p.strip() for p in sec.get("PROBLEMS", []) if p.strip()],
    }
    if backend != "firewalld":
        nft = "\n".join(sec.get("NFT", []))
        rec.update({"managed": False, "changes": {}, "unsupported": True,
                    "nft": nft[:NFT_LIMIT], "nft_truncated": len(nft) > NFT_LIMIT,
                    "counts": {"changes": 0, "drift_rt_perm": 0}})
        return rec

    rt_s, rt_p = parse_rule_block(sec.get("RUNTIME", []))
    pm_s, pm_p = parse_rule_block(sec.get("PERMANENT", []))
    rec["ssh_ports"] = guarded_ports(ssh_port, facts, host_port)
    allowed_s, allowed_p, managed = effective_policy(policy, res.host)
    rec["runtime"] = {"services": sorted(rt_s), "ports": sorted(rt_p)}
    rec["permanent"] = {"services": sorted(pm_s), "ports": sorted(pm_p)}
    rec["policy"] = {"services": sorted(allowed_s), "ports": sorted(allowed_p)}
    rec["managed"] = managed
    rec["rt_perm_drift"] = runtime_vs_permanent(rt_s, rt_p, pm_s, pm_p)
    if managed:
        rec["changes"] = compute_changes(allowed_s, allowed_p, rt_s, rt_p,
                                         pm_s, pm_p, rec["ssh_ports"], force)
    else:
        rec["changes"] = {"add_services": [], "remove_services": [],
                          "add_ports": [], "remove_ports": [], "blocked": [],
                          "note": "host not in policy; reported, not reconciled"}
    rec["counts"] = {"changes": change_count(rec["changes"]),
                     "blocked": len(rec["changes"].get("blocked", [])),
                     "drift_rt_perm": len(rec["rt_perm_drift"])}
    return rec


def _now():
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def build_plan(records, policy_path, ssh_port):
    ok = [r for r in records if r["reachable"]]
    return {
        "schema": PLAN_SCHEMA, "schema_version": SCHEMA_VERSION,
        "generated": _now(),
        "generator": {"tool": "linux-firewall", "version": __version__, "build": BUILD},
        "options": {"policy": policy_path, "ssh_port": ssh_port},
        "summary": {
            "hosts_total": len(records),
            "hosts_reachable": len(ok),
            "hosts_failed": len(records) - len(ok),
            "hosts_incomplete": sum(1 for r in ok if r["problems"]),
            "hosts_firewalld": sum(1 for r in ok if r["backend"] == "firewalld"),
            "hosts_unmanaged": sum(1 for r in ok if r["backend"] == "firewalld"
                                   and not r["managed"]),
            "total_changes": sum(r["counts"]["changes"] for r in ok),
            "blocked": sum(r["counts"].get("blocked", 0) for r in ok),
            "rt_perm_drift": sum(r["counts"]["drift_rt_perm"] for r in ok),
        },
        "hosts": records,
    }


def make_private(path):
    """Create `path` for the owner only, or take the others' rights away.

    The files describe what is open on which host. Devices such as /dev/stdout are
    left alone.
    """
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def write_plan(path, plan):
    make_private(path)
    with open(path, "w") as fh:
        json.dump(plan, fh, indent=2)
        fh.write("\n")


def load_plan(path):
    try:
        with open(path) as fh:
            plan = json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA:
        raise ValueError("not a %s file: %s" % (PLAN_SCHEMA, path))
    if not isinstance(plan.get("hosts"), list) or not all(
            isinstance(h, dict) and h.get("host") for h in plan["hosts"]):
        raise ValueError("%s is not a complete plan: no host list" % path)
    return plan


# ---------------------------------------------------------------------------
# Excel report
# ---------------------------------------------------------------------------

NAVY = "1F3864"
HIGH = "C00000"
MED = "ED7D31"
LOW = "FFC000"
GOOD = "70AD47"

CHANGE_FILL = {
    "remove service": (HIGH, "FFFFFF"), "remove port": (HIGH, "FFFFFF"),
    "add service": (GOOD, "FFFFFF"), "add port": (GOOD, "FFFFFF"),
    "blocked": (MED, "FFFFFF"),
}


def write_report(path, plan):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from xlsx_safe import clean, guard, safe_sheet_name, sweep, verify

    wb = Workbook()
    used = set()

    def sheet(title):
        return wb.create_sheet(safe_sheet_name(title, used))

    def header(ws, cols):
        ws.append(cols)
        for c in ws[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor=NAVY)
            c.alignment = Alignment(vertical="top", wrap_text=True)
        ws.freeze_panes = "A2"

    def paint(ws, col, key):
        if key in CHANGE_FILL:
            fill, font = CHANGE_FILL[key]
            cell = ws.cell(ws.max_row, col)
            cell.fill = PatternFill("solid", fgColor=fill)
            cell.font = Font(color=font)

    def row(ws, values):
        ws.append([clean(v) for v in values])
        for c in ws[ws.max_row]:
            guard(c)

    # Hosts are named as in the host list: what a machine calls itself may be
    # empty, or the same on two machines.
    hosts = plan["hosts"]
    ok = [h for h in hosts if h["reachable"]]

    ws = wb.active
    ws.title = safe_sheet_name("Summary", used)
    header(ws, ["Host", "Reported name", "Backend", "Zone", "Changes", "Blocked",
                "RT/perm drift", "Managed"])
    for h in sorted(ok, key=lambda x: -x["counts"]["changes"]):
        row(ws, [h["host"], h["hostname"], h.get("backend", ""), h.get("default_zone", ""),
                   h["counts"]["changes"], h["counts"].get("blocked", 0),
                   h["counts"]["drift_rt_perm"],
                   "yes" if h.get("managed") else "no"])
        if h["counts"]["changes"]:
            ws.cell(ws.max_row, 5).fill = PatternFill("solid", fgColor=LOW)
        if h["counts"].get("blocked"):
            ws.cell(ws.max_row, 6).fill = PatternFill("solid", fgColor=MED)
            ws.cell(ws.max_row, 6).font = Font(color="FFFFFF")

    ws = sheet("Policy Drift")
    header(ws, ["Host", "Change", "Type", "Name"])
    for h in ok:
        ch = h.get("changes", {})
        rows = ([("add service", "service", s) for s in ch.get("add_services", [])]
                + [("remove service", "service", s) for s in ch.get("remove_services", [])]
                + [("add port", "port", p) for p in ch.get("add_ports", [])]
                + [("remove port", "port", p) for p in ch.get("remove_ports", [])])
        for change, typ, name in rows:
            row(ws, [h["host"], change, typ, name])
            paint(ws, 2, change)
        for b in ch.get("blocked", []):
            row(ws, [h["host"], "blocked (%s)" % b["reason"], b["type"], b["name"]])
            paint(ws, 2, "blocked")

    ws = sheet("Effective Rules")
    header(ws, ["Host", "Zone", "Runtime services", "Runtime ports",
                "Policy services", "Policy ports"])
    for h in ok:
        if h["backend"] != "firewalld":
            row(ws, [h["host"], "", "(%s, not diffed)" % h["backend"], "", "", ""])
            continue
        row(ws, [h["host"], h.get("default_zone", ""),
                   " ".join(h["runtime"]["services"]),
                   " ".join(h["runtime"]["ports"]),
                   " ".join(h["policy"]["services"]),
                   " ".join(h["policy"]["ports"])])

    ws = sheet("Runtime vs Permanent")
    header(ws, ["Host", "Type", "Name", "In runtime", "In permanent"])
    for h in ok:
        for d in h.get("rt_perm_drift", []):
            row(ws, [h["host"], d["type"], d["name"],
                       "yes" if d["runtime"] else "", "yes" if d["permanent"] else ""])
            ws.cell(ws.max_row, 3).fill = PatternFill("solid", fgColor=LOW)

    ws = sheet("Errors")
    header(ws, ["Host", "Error"])
    for h in hosts:
        if not h["reachable"]:
            row(ws, [h["host"], h.get("error") or "unreachable"])
            for c in ws[ws.max_row]:
                c.fill = PatternFill("solid", fgColor=HIGH)
                c.font = Font(color="FFFFFF")
        for p in h.get("problems") or []:
            row(ws, [h["host"], "incomplete: %s" % p])

    ws = sheet("nftables")
    header(ws, ["Host", "Ruleset"])
    for h in ok:
        for line in (h.get("nft") or "").splitlines():
            row(ws, [h["host"], line.expandtabs(4)])
        if h.get("nft_truncated"):
            row(ws, [h["host"], "(cut here: the ruleset is longer)"])
    ws.column_dimensions["B"].width = 100

    ws = sheet("About")
    s = plan["summary"]
    o = plan.get("options", {})
    about = [
        ("Tool", "linux-firewall %s" % __version__),
        ("Build", plan["generator"].get("build", BUILD)),
        ("Generated", plan["generated"]),
        ("Policy", o.get("policy", "")),
        ("Control SSH port (guarded)", o.get("ssh_port", DEFAULT_SSH_PORT)),
        ("Hosts total", s["hosts_total"]),
        ("Hosts reachable", s["hosts_reachable"]),
        ("Hosts on firewalld", s["hosts_firewalld"]),
        ("Hosts unmanaged (no policy)", s["hosts_unmanaged"]),
        ("Hosts read only in part", s.get("hosts_incomplete", "")),
        ("Total changes", s["total_changes"]),
        ("Blocked by SSH guard", s["blocked"]),
        ("Runtime/permanent drift", s["rt_perm_drift"]),
        ("Note", "apply reconciles firewalld only, re-validates live, writes "
                 "permanent then reloads and verifies. Removing SSH is blocked "
                 "unless --force. Unmanaged hosts are reported, not changed."),
    ]
    for k, v in about:
        row(ws, [k, v])
    ws.column_dimensions["A"].width = 28
    ws.column_dimensions["B"].width = 74

    for w in wb.worksheets:
        for col in "ABCDEF":
            if w[col + "1"].value:
                w.column_dimensions[col].width = max(
                    w.column_dimensions[col].width or 0, 16)

    swept = sweep(wb)
    make_private(path)
    wb.save(path)
    bad = verify(path)
    if bad:
        raise RuntimeError("report has formula cells after sweep: %s" % bad)
    return swept


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def printable(msg):
    """Names and errors come from remote machines, so anything that could drive
    the terminal is shown as an escape instead."""
    return "".join(c if c.isprintable() or c == "\n"
                   else c.encode("unicode_escape").decode() for c in str(msg))


def say(msg):
    print(printable(msg).encode("utf-8", "backslashreplace").decode(),
          file=sys.stderr, flush=True)


def do_discover(hosts, cfg, policy, args):
    say("linux-firewall %s [build %s]: discover, %d host(s)"
        % (__version__, BUILD, len(hosts)))
    script = build_discover_script(args.backend == "nftables")
    records = []
    ports = {host_label(h): h.get("port") or cfg.port for h in hosts}
    for res in run_fleet(hosts, script, cfg, workers=args.workers):
        # guard evaluated (force=False) so blocked removals surface in the plan
        rec = host_record(res, policy, args.ssh_port, force=False,
                          host_port=ports.get(res.host))
        records.append(rec)
        if not rec["reachable"]:
            say("  %-40s FAILED: %s" % (res.host, rec["error"]))
        elif rec["backend"] != "firewalld":
            say("  %-40s %s (not diffed)" % (res.host, rec["backend"]))
            for p in rec["problems"]:
                say("    incomplete: %s" % p)
        else:
            say("  %-40s %d change(s)%s%s"
                % (res.host, rec["counts"]["changes"],
                   "  %d blocked" % rec["counts"]["blocked"] if rec["counts"].get("blocked") else "",
                   "  unmanaged" if not rec["managed"] else ""))
    records.sort(key=lambda r: (not r["reachable"], -r["counts"]["changes"]))
    plan = build_plan(records, args.policy, args.ssh_port)
    write_plan(args.plan, plan)
    write_report(args.output, plan)
    s = plan["summary"]
    say("\nPlan:   %s\nReport: %s" % (args.plan, args.output))
    say("Totals: %d change(s) across %d firewalld host(s), %d blocked, %d rt/perm drift"
        % (s["total_changes"], s["hosts_firewalld"], s["blocked"], s["rt_perm_drift"]))
    return plan


def _confirm(prompt, force):
    if force:
        return True
    try:
        return input(printable(prompt) + " [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


KINDS = ("add_services", "remove_services", "add_ports", "remove_ports")


def split_by_plan(live, planned, guard_off):
    """(changes that are in the plan and still needed, {kind: names} not in it).

    With the guard off, what the plan lists as blocked counts as planned.
    """
    blocked = {"remove_services": set(), "remove_ports": set()}
    if guard_off:
        for b in planned.get("blocked", []):
            blocked["remove_%ss" % b["type"]].add(b["name"])
    todo, new = {"blocked": live["blocked"]}, {}
    for kind in KINDS:
        known = set(planned.get(kind, [])) | blocked.get(kind, set())
        todo[kind] = [n for n in live[kind] if n in known]
        extra = [n for n in live[kind] if n not in known]
        if extra:
            new[kind] = extra
    return todo, new


def do_apply(plan, hosts, cfg, policy, ssh_port, guard_off, confirm_skip, results_path):
    say("linux-firewall %s [build %s]: apply%s"
        % (__version__, BUILD, " (--force: SSH guard OFF)" if guard_off else ""))
    by_label = {host_label(h): h for h in hosts}
    results = []
    # Written first, so that a path that cannot be written stops the run here, and
    # after every host, so that an interruption loses nothing.
    _write_results(results_path, plan, results)
    try:
        for prec in plan["hosts"]:
            if (not prec["reachable"] or prec.get("backend") != "firewalld"
                    or not prec.get("managed")):
                continue
            blocked = guard_off and prec["counts"].get("blocked")
            if not prec["counts"]["changes"] and not blocked:
                continue
            entry = {"host": prec["host"], "reachable": None, "error": None,
                     "status": "interrupted"}
            results.append(entry)
            _apply_host(entry, prec, by_label.get(prec["host"]), cfg, policy, ssh_port,
                        guard_off, confirm_skip,
                        lambda: _write_results(results_path, plan, results))
            _write_results(results_path, plan, results)
    finally:
        _write_results(results_path, plan, results)
        say("Results: %s" % results_path)
        _summarize(results)
    return results


def _apply_host(entry, prec, host, cfg, policy, ssh_port, guard_off, confirm_skip, save):
    label = prec["host"]
    if host is None:
        # -H is the boundary: never connect to a host only the plan names.
        entry.update(error="not in the -H host list", status="not_in_hosts")
        say("  %-40s skipped: not in the -H host list" % label)
        return
    # RE-VALIDATE against live ruleset
    live = run_one(host, build_discover_script(False), cfg)
    rec = host_record(live, policy, ssh_port, force=guard_off,
                      host_port=host.get("port") or getattr(cfg, "port", None))
    entry["reachable"] = rec["reachable"]
    error = rec["error"]
    if not error and rec["backend"] != "firewalld":
        error = "firewalld is not running any more"
    if not error and not rec["managed"]:
        error = "the policy does not cover this host any more"
    if error:
        entry.update(error=error, status="revalidation_failed")
        say("  %-40s re-validation failed: %s" % (label, error))
        return
    ch, new = split_by_plan(rec["changes"], prec["changes"], guard_off)
    entry["blocked"] = ch["blocked"]
    if new:
        entry["not_in_plan"] = new
        say("  %-40s not in the plan, left alone (run discover again): %s"
            % (label, _describe(new)))
    if ch["blocked"]:
        say("  %-40s SSH guard blocking: %s"
            % (label, ", ".join(b["name"] for b in ch["blocked"])))
    if change_count(ch) == 0:
        entry.update(status="already_converged", applied=[])
        say("  %-40s nothing from the plan is left to do" % label)
        return
    # A reload makes the permanent config live, so it would also carry out a change
    # that nobody has reviewed.
    drift = {d["name"] for d in rec["rt_perm_drift"]}
    unseen = sorted(drift & {n for names in new.values() for n in names})
    if unseen:
        entry.update(status="plan_outdated",
                     error="a reload would also change: %s" % ", ".join(unseen))
        say("    not touched: %s" % entry["error"])
        return
    name = ("" if rec["hostname"] == host["target"]
            else " (calls itself %s)" % rec["hostname"])
    if not _confirm("  Apply to %s%s [%s]?" % (label, name, _describe(ch)), confirm_skip):
        entry["status"] = "skipped"
        say("    skipped")
        return
    # Written before the change: if this run dies now, its state is not known.
    entry["unknown"] = _describe(ch)
    save()
    out = run_one(host, build_apply_script(
        rec["default_zone"], ch["add_services"], ch["remove_services"],
        ch["add_ports"], ch["remove_ports"],
        ssh_ports=() if guard_off else rec["ssh_ports"]), cfg)
    del entry["unknown"]
    entry.update(_parse_apply(out))
    if entry["status"] == "applied":
        _verify(entry, rec, new)
    say("    %s (reload %s)" % (entry["status"], entry["reload"] or "unknown"))
    if entry["error"]:
        say("    ERROR: %s" % entry["error"])
    if entry["failed"]:
        say("    failed: %s" % ", ".join(entry["failed"]))
    if entry["reload"] == "refused":
        say("    SSH is open only in the runtime config; a reload would close "
            "it. Permanent rules were written but not loaded. Add SSH to the "
            "policy, or use --force.")


def _verify(entry, rec, new):
    """Compare the rules after the reload with the policy, apart from what was
    left alone on purpose."""
    services, ports = entry.pop("live")
    left = {b["name"] for b in entry["blocked"]} | {n for v in new.values() for n in v}
    have = services | ports
    want = set(rec["policy"]["services"]) | set(rec["policy"]["ports"])
    missing = sorted(n for n in want - have - left if not covered(n, ports))
    extra = sorted(have - want - left)
    if missing or extra:
        entry.update(status="verify_failed", missing=missing, extra=extra,
                     error="after the reload, missing: %s; still open: %s"
                           % (", ".join(missing) or "none", ", ".join(extra) or "none"))


def _describe(ch):
    signs = ("+svc ", "-svc ", "+port ", "-port ")
    return "; ".join(sign + ",".join(ch[kind]) for sign, kind in zip(signs, KINDS)
                     if ch.get(kind)) or "no changes"


def _parse_apply(res):
    applied, failed, reload_ok = [], [], None
    sec = split_sections(res.stdout)
    lines = sec.get("APPLY", [])
    live = parse_rule_block([line[len("verify_"):] for line in lines
                             if line.startswith("verify_")])
    for line in lines:
        if "|" not in line:
            continue
        label, st = line.rsplit("|", 1)
        st = st.strip()
        if label == "reload":
            reload_ok = st
        elif label.startswith(("add ", "remove ")):
            (applied if st == "ok" else failed).append(label)
    status = "applied" if not failed and reload_ok == "ok" else "partial"
    error = res.error
    if not res.ok or "END" not in sec:     # connection lost: the rest is unknown
        status, error = "error", error or "the output was cut off"
    out = {"status": status, "applied": applied, "failed": failed,
           "reload": reload_ok, "error": error}
    if status == "applied":
        out["live"] = live
    return out


def _write_results(path, plan, results):
    doc = {"schema": RESULT_SCHEMA, "schema_version": SCHEMA_VERSION,
           "generated": _now(),
           "generator": {"tool": "linux-firewall", "version": __version__, "build": BUILD},
           "plan": {"generated": plan.get("generated"),
                    "generator": plan.get("generator")},
           "hosts": results}
    make_private(path)
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


# Statuses that mean the plan was not carried out as asked.
FAILED = ("partial", "error", "revalidation_failed", "verify_failed", "plan_outdated",
          "interrupted")


def _summarize(results):
    from collections import Counter
    c = Counter(r["status"] for r in results)
    say("\nApplied: %d  partial: %d  skipped: %d  converged: %d"
        % (c.get("applied", 0), c.get("partial", 0), c.get("skipped", 0),
           c.get("already_converged", 0)))
    rest = ["%s: %d" % (k.replace("_", " "), c[k])
            for k in FAILED[1:] + ("not_in_hosts",) if c.get(k)]
    if rest:
        say("  ".join(rest))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_cfg(args):
    cfg = SSHConfig(
        user=args.user, port=args.port, identity=args.identity,
        escalate=args.escalate, ask_ssh_pass=args.ask_ssh_pass,
        ssh_pass_env=args.ssh_pass_env, ask_sudo_pass=args.ask_sudo_pass,
        sudo_pass_same_as_ssh=args.sudo_pass_same_as_ssh,
        host_key_checking=args.host_key_checking, ssh_opts=args.ssh_opt,
        connect_timeout=args.connect_timeout, cmd_timeout=args.cmd_timeout)
    cfg.resolve_passwords()
    return cfg


def _add_conn_args(ap):
    ap.add_argument("-H", "--hosts", metavar="FILE", help="host list file")
    ap.add_argument("-u", "--user", help="default SSH user")
    ap.add_argument("-p", "--port", help="default SSH port")
    ap.add_argument("-i", "--identity", help="SSH private key")
    ap.add_argument("--escalate", choices=("none", "sudo"), default="sudo")
    ap.add_argument("--ask-ssh-pass", action="store_true")
    ap.add_argument("--ssh-pass-env", metavar="VAR")
    ap.add_argument("--ask-sudo-pass", action="store_true")
    ap.add_argument("--sudo-pass-same-as-ssh", action="store_true")
    ap.add_argument("--ssh-opt", action="append", default=[], metavar="OPT")
    ap.add_argument("--host-key-checking", default="accept-new")
    ap.add_argument("--connect-timeout", type=int, default=10)
    ap.add_argument("--cmd-timeout", type=int, default=120)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--ssh-port", type=ssh_port_arg,
                    help="control SSH port the guard protects (default 22/tcp; "
                         "for apply, the port recorded in the plan)")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="linux-firewall",
        description="firewalld policy audit and reconciliation for a RHEL 9 fleet.")
    ap.add_argument("--version", action="version",
                    version="linux-firewall %s (build %s)" % (__version__, BUILD))
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover", help="diff the fleet against a policy")
    _add_conn_args(d)
    d.add_argument("--policy", required=True, help="JSON or YAML policy file")
    d.add_argument("--backend", choices=("firewalld", "nftables"), default="firewalld",
                   help="nftables forces a raw ruleset dump (no diff/apply)")
    d.add_argument("--plan", default="firewall_plan.json")
    d.add_argument("-o", "--output", default="firewall_report.xlsx")

    a = sub.add_parser("apply", help="reconcile firewalld from a plan")
    _add_conn_args(a)
    a.add_argument("--plan", required=True)
    a.add_argument("--policy", required=True,
                   help="same policy used for discover (re-validated live)")
    a.add_argument("--results", default="firewall_results.json")
    a.add_argument("--force", action="store_true",
                   help="disable the SSH lockout guard (dangerous)")
    a.add_argument("-y", "--yes", dest="force_confirm", action="store_true",
                   help="skip per-host confirmation")

    rp = sub.add_parser("report", help="re-render a plan to xlsx (no SSH)")
    rp.add_argument("--plan", required=True)
    rp.add_argument("-o", "--output", default="firewall_report.xlsx")

    args = ap.parse_args(argv)

    try:
        if args.cmd == "report":
            plan = load_plan(args.plan)
            try:
                write_report(args.output, plan)
            except (KeyError, TypeError, AttributeError) as e:
                raise ValueError("%s is not a complete plan: %r" % (args.plan, e))
            say("Report: %s" % args.output)
            return EXIT_OK

        hosts = parse_hosts(args.hosts) if args.hosts else []
        if not hosts:
            ap.error("no hosts: pass -H/--hosts FILE")
        policy = load_policy(args.policy)
        if args.cmd == "discover":
            args.ssh_port = args.ssh_port or DEFAULT_SSH_PORT
            s = do_discover(hosts, build_cfg(args), policy, args)["summary"]
            bad = s["hosts_failed"] or s["hosts_incomplete"]
        else:
            plan = load_plan(args.plan)
            try:
                ssh_port = args.ssh_port or ssh_port_arg(
                    plan.get("options", {}).get("ssh_port", DEFAULT_SSH_PORT))
            except argparse.ArgumentTypeError as e:
                raise ValueError("%s: ssh_port: %s" % (args.plan, e))
            # --force disables the SSH guard; -y/--yes skips per-host confirmation.
            results = do_apply(plan, hosts, build_cfg(args), policy, ssh_port,
                               guard_off=args.force, confirm_skip=args.force_confirm,
                               results_path=args.results)
            bad = any(r["status"] in FAILED for r in results)
    except (OSError, RuntimeError, ValueError) as e:
        say("error: %s" % e)
        return EXIT_USAGE
    except KeyboardInterrupt:
        say("\ninterrupted")
        return EXIT_INTERRUPTED
    return EXIT_INCOMPLETE if bad else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
