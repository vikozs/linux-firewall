import json
import os

import pytest

import linux_firewall as lf
from ssh_exec import Result

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def fixture(name):
    with open(os.path.join(FIX, name)) as fh:
        return fh.read()


def policy():
    return lf.load_policy(os.path.join(FIX, "policy.json"))


def rec(name, host, force=False):
    return lf.host_record(Result(host, ok=True, stdout=fixture(name)),
                          policy(), lf.DEFAULT_SSH_PORT, force)


# --- policy loading / effective policy --------------------------------------

def test_load_policy_json():
    p = policy()
    assert "web" in p["groups"]


def test_load_policy_rejects_non_mapping(tmp_path):
    p = tmp_path / "p.json"
    p.write_text("[1,2,3]")
    with pytest.raises(ValueError):
        lf.load_policy(str(p))


def test_effective_policy_group_merge():
    s, ports, managed = lf.effective_policy(policy(), "web01.hostname.loc")
    assert s == {"ssh", "http", "https"}
    assert ports == {"8443/tcp", "9100/tcp"}
    assert managed is True


def test_effective_policy_host_specific():
    s, ports, managed = lf.effective_policy(policy(), "db01.hostname.loc")
    assert s == {"ssh"} and ports == {"5432/tcp"} and managed


def test_effective_policy_unmanaged_host():
    s, ports, managed = lf.effective_policy(policy(), "rogue.hostname.loc")
    assert managed is False


def test_effective_policy_unknown_group_errors():
    with pytest.raises(ValueError):
        lf.effective_policy({"hosts": {"h": {"group": "nope"}}}, "h")


def test_norm_port():
    assert lf._norm_port("8443") == "8443/tcp"
    assert lf._norm_port("53/udp") == "53/udp"


# --- parsing ----------------------------------------------------------------

def test_parse_rule_block():
    s, p = lf.parse_rule_block(["services|ssh http", "ports|8443/tcp 23/tcp"])
    assert s == {"ssh", "http"} and p == {"8443/tcp", "23/tcp"}


# --- diff -------------------------------------------------------------------

def test_changes_web01():
    r = rec("discover_web01.txt", "web01.hostname.loc")
    ch = r["changes"]
    assert ch["add_services"] == ["https"]
    assert ch["remove_services"] == ["telnet"]
    assert ch["add_ports"] == ["9100/tcp"]
    assert ch["remove_ports"] == ["23/tcp"]
    assert ch["blocked"] == []
    assert r["managed"] is True
    # telnet and 23/tcp are runtime-only -> runtime/permanent drift
    drift = {(d["type"], d["name"]) for d in r["rt_perm_drift"]}
    assert ("service", "telnet") in drift and ("port", "23/tcp") in drift


def test_ssh_guard_blocks_ssh_removal():
    r = rec("discover_guard.txt", "guard.hostname.loc", force=False)
    ch = r["changes"]
    # policy omits ssh and all ports; guard must block removing ssh + 22/tcp
    assert "ssh" not in ch["remove_services"]
    assert "22/tcp" not in ch["remove_ports"]
    blocked = {(b["type"], b["name"]) for b in ch["blocked"]}
    assert ("service", "ssh") in blocked
    assert ("port", "22/tcp") in blocked


def test_force_disables_ssh_guard():
    r = rec("discover_guard.txt", "guard.hostname.loc", force=True)
    ch = r["changes"]
    assert "ssh" in ch["remove_services"]
    assert "22/tcp" in ch["remove_ports"]
    assert ch["blocked"] == []


def test_unmanaged_host_proposes_no_removals():
    r = rec("discover_unmanaged.txt", "rogue.hostname.loc")
    assert r["managed"] is False
    assert r["counts"]["changes"] == 0
    assert r["changes"].get("note")


def test_nftables_backend_not_diffed():
    r = rec("discover_nft.txt", "nftbox.hostname.loc")
    assert r["backend"] == "nftables"
    assert r.get("unsupported") is True
    assert r["counts"]["changes"] == 0
    assert "table inet filter" in r["nft"]


def test_unreachable_host():
    r = lf.host_record(Result("dead", ok=False, error="timeout"),
                       policy(), lf.DEFAULT_SSH_PORT, False)
    assert r["reachable"] is False


# --- change/count helpers ---------------------------------------------------

def test_change_count():
    ch = {"add_services": ["a"], "remove_services": ["b"],
          "add_ports": ["1/tcp"], "remove_ports": [], "blocked": []}
    assert lf.change_count(ch) == 3


def test_runtime_vs_permanent():
    d = lf.runtime_vs_permanent({"ssh", "http"}, {"80/tcp"},
                                {"ssh"}, {"80/tcp", "443/tcp"})
    names = {(x["type"], x["name"]) for x in d}
    assert ("service", "http") in names       # runtime only
    assert ("port", "443/tcp") in names        # permanent only


# --- apply script + result parsing ------------------------------------------

def test_apply_script_permanent_reload_verify():
    s = lf.build_apply_script("public", ["https"], ["telnet"],
                              ["9100/tcp"], ["23/tcp"])
    assert "--permanent" in s
    assert "--add-service=https" in s and "--remove-service=telnet" in s
    assert "--add-port=9100/tcp" in s and "--remove-port=23/tcp" in s
    assert "--reload" in s
    assert "verify_services" in s


def test_apply_script_quotes_zone():
    s = lf.build_apply_script("a;b", [], [], [], [])
    assert "'a;b'" in s


def test_parse_apply():
    body = ("===APPLY==="
            "\nadd service https|ok\nremove service telnet|ok\n"
            "add port 9100/tcp|ok\nreload|ok\n"
            "verify_services|ssh http https\n===END===\n")
    out = lf._parse_apply(Result("h", ok=True, stdout=body))
    assert out["status"] == "applied"
    assert out["reload"] == "ok"
    assert len(out["applied"]) == 3 and out["failed"] == []


def test_parse_apply_partial_on_failure():
    body = ("===APPLY===\nadd service https|fail\nreload|ok\n===END===\n")
    out = lf._parse_apply(Result("h", ok=True, stdout=body))
    assert out["status"] == "partial" and out["failed"]


# --- plan / IO --------------------------------------------------------------

def test_build_plan_summary():
    recs = [rec("discover_web01.txt", "web01.hostname.loc"),
            rec("discover_guard.txt", "guard.hostname.loc"),
            rec("discover_unmanaged.txt", "rogue.hostname.loc"),
            lf.host_record(Result("dead", ok=False, error="x"),
                           policy(), lf.DEFAULT_SSH_PORT, False)]
    plan = lf.build_plan(recs, "policy.json", lf.DEFAULT_SSH_PORT)
    s = plan["summary"]
    assert s["hosts_total"] == 4 and s["hosts_reachable"] == 3
    assert s["hosts_firewalld"] == 3
    assert s["hosts_unmanaged"] == 1
    assert s["blocked"] == 2                     # ssh service + 22/tcp on guard host
    assert plan["schema"] == lf.PLAN_SCHEMA


def test_plan_roundtrip(tmp_path):
    plan = lf.build_plan([rec("discover_web01.txt", "web01.hostname.loc")],
                         "policy.json", lf.DEFAULT_SSH_PORT)
    p = tmp_path / "plan.json"
    lf.write_plan(str(p), plan)
    assert lf.load_plan(str(p))["summary"]["total_changes"] == 4


def test_load_plan_rejects_wrong_schema(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"schema": "nope"}))
    with pytest.raises(ValueError):
        lf.load_plan(str(p))


# --- report -----------------------------------------------------------------

def test_write_report_is_formula_clean(tmp_path):
    from xlsx_safe import verify
    recs = [rec("discover_web01.txt", "web01.hostname.loc"),
            rec("discover_guard.txt", "guard.hostname.loc"),
            rec("discover_nft.txt", "nftbox.hostname.loc"),
            lf.host_record(Result("dead", ok=False, error="x"),
                           policy(), lf.DEFAULT_SSH_PORT, False)]
    plan = lf.build_plan(recs, "policy.json", lf.DEFAULT_SSH_PORT)
    out = tmp_path / "r.xlsx"
    lf.write_report(str(out), plan)
    assert verify(str(out)) == {}
    from openpyxl import load_workbook
    names = load_workbook(str(out)).sheetnames
    for s in ("Summary", "Policy Drift", "Effective Rules",
              "Runtime vs Permanent", "Errors", "About"):
        assert s in names


def test_report_neutralizes_formula_injection(tmp_path):
    from xlsx_safe import verify
    body = ("===FACTS===\nhostname==cmd|'/C calc'!A1\nfirewalld=running\n"
            "backend=firewalld\ndefault_zone=public\n===RUNTIME===\n"
            "services|ssh\nports|22/tcp\n===PERMANENT===\nservices|ssh\n"
            "ports|22/tcp\n===END===\n")
    r = lf.host_record(Result("db01.hostname.loc", ok=True, stdout=body),
                       policy(), lf.DEFAULT_SSH_PORT, False)
    plan = lf.build_plan([r], "policy.json", lf.DEFAULT_SSH_PORT)
    out = tmp_path / "r.xlsx"
    lf.write_report(str(out), plan)
    assert verify(str(out)) == {}


# --- collector --------------------------------------------------------------

def test_discover_scripts_valid_bash():
    import subprocess
    for s in (lf.build_discover_script(False), lf.build_discover_script(True),
              lf.build_apply_script("public", ["http"], ["telnet"],
                                    ["8443/tcp"], ["23/tcp"])):
        r = subprocess.run(["bash", "-n"], input=s, text=True,
                           capture_output=True)
        assert r.returncode == 0, r.stderr


# --- apply safety -----------------------------------------------------------

FAKE_FW = """#!/bin/bash
# state: files runtime/<service|port>=<name> and permanent/...
cd %s; mode=runtime
for a in "$@"; do case "$a" in
  --permanent) mode=permanent ;;
  --reload) rm -f runtime/*; cp permanent/* runtime/ 2>/dev/null; echo r >> reloads; exit 0 ;;
  --query-*) [ -e "$mode/$(echo "${a#--query-}" | tr / _)" ]; exit ;;
  --state) exit 0 ;;
  --get-default-zone) echo public; exit 0 ;;
  --get-active-zones) echo public; exit 0 ;;
  --list-services) ls $mode | sed -n 's/^service=//p' | tr '\\n' ' '; exit 0 ;;
  --list-ports) ls $mode | sed -n 's/^port=//p' | tr _ / | tr '\\n' ' '; exit 0 ;;
  --add-*) touch "$mode/$(echo "${a#--add-}" | tr / _)"; exit 0 ;;
  --remove-*) rm -f "$mode/$(echo "${a#--remove-}" | tr / _)"; exit 0 ;;
esac; done
"""


class FakeHost:
    """A host whose firewall-cmd is a stub over two directories."""

    def __init__(self, tmp_path, runtime, permanent, label="web01"):
        self.dir, self.label, self.seen = tmp_path, label, []
        for mode, names in (("runtime", runtime), ("permanent", permanent)):
            (tmp_path / mode).mkdir()
            for n in names:
                (tmp_path / mode / n.replace("/", "_")).touch()
        fw = tmp_path / "firewall-cmd"
        fw.write_text(FAKE_FW % tmp_path)
        fw.chmod(0o755)

    def run_one(self, host, script, cfg):
        import subprocess
        self.seen.append(host)
        env = dict(os.environ, PATH="%s:%s" % (self.dir, os.environ["PATH"]))
        out = subprocess.run(["bash"], input=script, text=True, env=env,
                             capture_output=True, cwd=str(self.dir))
        return Result(self.label, ok=True, stdout=out.stdout)

    def rules(self, mode="runtime"):
        return {p.name.replace("_", "/") for p in (self.dir / mode).iterdir()}

    def apply(self, monkeypatch, pol, ssh_port="22/tcp", hosts=None, force=False):
        monkeypatch.setattr(lf, "run_one", self.run_one)
        live = self.run_one(None, lf.build_discover_script(False), None)
        plan = lf.build_plan([lf.host_record(live, pol, ssh_port, force)], "p", ssh_port)
        self.seen.clear()
        hosts = hosts or [{"target": "web01", "user": None, "port": None}]
        return lf.do_apply(plan, hosts, None, pol, ssh_port, force, True,
                           str(self.dir / "r.json"))


def _policy(services=(), ports=()):
    return {"hosts": {"web01": {"allow_services": list(services),
                                "allow_ports": list(ports)}}}


def test_runtime_only_allowed_rules_survive_reload(monkeypatch, tmp_path):
    h = FakeHost(tmp_path, ["service=ssh"], [])
    res = h.apply(monkeypatch, _policy(["ssh", "https"]))
    assert res[0]["status"] == "applied"
    assert h.rules() == {"service=ssh", "service=https"}


def test_permanent_only_disallowed_rule_is_removed(monkeypatch, tmp_path):
    h = FakeHost(tmp_path, ["service=ssh"], ["service=ssh", "service=telnet"])
    h.apply(monkeypatch, _policy(["ssh", "https"]))
    assert h.rules() == {"service=ssh", "service=https"}


@pytest.mark.parametrize("ssh,port", [("service=ssh", "22/tcp"),
                                      ("port=2222/tcp", "2222/tcp"),
                                      ("port=2200-2300/tcp", "2222/tcp")])
def test_reload_refused_when_blocked_ssh_is_runtime_only(monkeypatch, tmp_path,
                                                         ssh, port):
    h = FakeHost(tmp_path, [ssh], [])
    res = h.apply(monkeypatch, _policy(["https"]), ssh_port=port)
    assert res[0]["reload"] == "refused" and res[0]["status"] == "partial"
    assert ssh in h.rules()


def test_force_disables_the_reload_guard(monkeypatch, tmp_path):
    h = FakeHost(tmp_path, ["service=ssh"], [])
    res = h.apply(monkeypatch, _policy(["https"]), force=True)
    assert res[0]["reload"] == "ok" and h.rules() == {"service=https"}


def test_guard_blocks_a_range_covering_the_ssh_port():
    ch = lf.compute_changes(set(), set(), set(), {"2200-2300/tcp", "80/tcp"},
                            set(), set(), "2222/tcp", False)
    assert ch["remove_ports"] == ["80/tcp"]
    assert [b["name"] for b in ch["blocked"]] == ["2200-2300/tcp"]


@pytest.mark.parametrize("rule,port,want", [
    ("22/tcp", "22/tcp", True), ("20-30/tcp", "22/tcp", True),
    ("20-30/udp", "22/tcp", False), ("23-30/tcp", "22/tcp", False)])
def test_port_covers(rule, port, want):
    assert lf.port_covers(rule, port) is want


def test_ssh_port_argument_is_normalised_and_checked():
    import argparse
    assert lf.ssh_port_arg("2222") == lf.ssh_port_arg("2222/tcp") == "2222/tcp"
    for bad in ("ssh", "0", "70000", "22/udp", "20-30"):
        with pytest.raises(argparse.ArgumentTypeError):
            lf.ssh_port_arg(bad)


@pytest.mark.parametrize("flag,want", [([], "22/tcp"), (["--ssh-port", "2222"], "2222/tcp")])
def test_apply_ssh_port_flag_overrides_plan(monkeypatch, tmp_path, flag, want):
    plan, hosts = tmp_path / "plan.json", tmp_path / "hosts"
    lf.write_plan(str(plan), lf.build_plan([], "p", "22/tcp"))
    hosts.write_text("web01\n")
    got = []
    monkeypatch.setattr(lf, "do_apply", lambda *a, **k: got.append(a[4]))
    assert lf.main(["apply", "--plan", str(plan), "-H", str(hosts), "--policy",
                    os.path.join(FIX, "policy.json")] + flag) == 0
    assert got == [want]


@pytest.mark.parametrize("label", ["admin@web01.hostname.loc", "web01.hostname.loc:2222",
                                   "admin@web01.hostname.loc:2222"])
def test_policy_matches_host_written_with_user_or_port(label):
    assert lf.effective_policy(policy(), label) == \
        lf.effective_policy(policy(), "web01.hostname.loc")


def test_apply_connects_with_the_listed_user_and_port(monkeypatch, tmp_path):
    host = {"target": "web01", "user": "admin", "port": "2222"}
    h = FakeHost(tmp_path, ["service=ssh"], ["service=ssh"], "admin@web01:2222")
    h.apply(monkeypatch, _policy(["ssh", "https"]), hosts=[host])
    assert h.seen and all(x == host for x in h.seen)


def test_apply_never_connects_outside_the_host_list(monkeypatch, tmp_path):
    h = FakeHost(tmp_path, ["service=ssh"], ["service=ssh"])
    res = h.apply(monkeypatch, _policy(["ssh", "https"]),
                  hosts=[{"target": "other", "user": None, "port": None}])
    assert h.seen == [] and res[0]["status"] == "not_in_hosts"


def test_rule_names_are_never_executed(tmp_path):
    h = FakeHost(tmp_path, [], [])
    h.run_one(None, lf.build_apply_script("public", ["$(touch pwned)"], [],
                                          ["1/tcp;touch pwned"], []), None)
    assert not (tmp_path / "pwned").exists()


def test_parse_apply_keeps_partial_output_of_a_lost_connection():
    out = lf._parse_apply(Result("h", ok=False, error="reset",
                                 stdout="===APPLY===\nadd service https|ok\n"))
    assert out["status"] == "error" and out["applied"] == ["add service https"]
