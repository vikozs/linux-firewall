import json
import os
import stat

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
[ -e broken ] && case "$*" in *$(cat broken)*) echo "D-Bus error" >&2; exit 1;; esac
for a in "$@"; do case "$a" in
  --permanent) mode=permanent ;;
  --reload) rm -f runtime/*; cp permanent/* runtime/ 2>/dev/null; echo r >> reloads; exit 0 ;;
  --query-*) [ -e "$mode/$(echo "${a#--query-}" | tr / _)" ]; exit ;;
  --state) exit $(cat state 2>/dev/null || echo 0) ;;
  --get-default-zone) echo public; exit 0 ;;
  --get-active-zones) printf 'public\\n  interfaces: eth0\\n  sources: 10.0.0.0/8\\ntrusted\\n  interfaces: lo\\n'; exit 0 ;;
  --list-services) ls $mode | sed -n 's/^service=//p' | tr '\\n' ' '; exit 0 ;;
  --list-ports) ls $mode | sed -n 's/^port=//p' | tr _ / | tr '\\n' ' '; exit 0 ;;
  --add-*) touch "$mode/$(echo "${a#--add-}" | tr / _)"; exit 0 ;;
  --remove-*) rm -f "$mode/$(echo "${a#--remove-}" | tr / _)"; exit 0 ;;
esac; done
"""


class FakeHost:
    """A host whose firewall-cmd is a stub over two directories."""

    def __init__(self, tmp_path, runtime, permanent, label="web01"):
        self.dir, self.label, self.seen, self.env = tmp_path, label, [], {}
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
        env = dict(os.environ, PATH="%s:%s" % (self.dir, os.environ["PATH"]), **self.env)
        out = subprocess.run(["bash"], input=script, text=True, env=env,
                             capture_output=True, cwd=str(self.dir))
        return Result(self.label, ok=True, stdout=out.stdout)

    def rules(self, mode="runtime"):
        return {p.name.replace("_", "/") for p in (self.dir / mode).iterdir()}

    def discover(self, pol, ssh_port="22/tcp"):
        live = self.run_one(None, lf.build_discover_script(False), None)
        return lf.host_record(live, pol, ssh_port, False)

    def apply(self, monkeypatch, pol, ssh_port="22/tcp", hosts=None, force=False,
              between=None, yes=True):
        monkeypatch.setattr(lf, "run_one", self.run_one)
        plan = lf.build_plan([self.discover(pol, ssh_port)], "p", ssh_port)
        self.seen.clear()
        if between:
            between()
        hosts = hosts or [{"target": "web01", "user": None, "port": None}]
        return lf.do_apply(plan, hosts, None, pol, ssh_port, force, yes,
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
                            set(), set(), ["2222/tcp"], False)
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
    monkeypatch.setattr(lf, "do_apply", lambda *a, **k: got.append(a[4]) or [])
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


# --- policy checks ----------------------------------------------------------

@pytest.mark.parametrize("bad", [
    {"defaults": {"allow_services": "http"}},
    {"defaults": {"allow_ports": 80}},
    {"defaults": {"allow_ports": ["99999"]}},
    {"defaults": {"allow_ports": ["30-20/tcp"]}},
    {"defaults": {"allow_ports": ["$(x)/tcp"]}},
    {"defaults": {"allow_services": ["a b"]}},
    {"defaults": {"allow_service": ["ssh"]}},
    {"host": {}},
    {"hosts": ["web01"]},
    {"hosts": {"h": {"group": "wbe"}}, "groups": {"web": {}}}])
def test_policy_that_would_not_mean_what_it_says_is_refused(tmp_path, bad):
    p = tmp_path / "p.json"
    p.write_text(json.dumps(bad))
    with pytest.raises(ValueError):
        lf.load_policy(str(p))


def test_policy_accepts_numbers_ranges_and_comments(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"_note": "x", "defaults": {
        "_why": "y", "allow_ports": [8443, "20-30", "53/udp"], "allow_services": None}}))
    assert lf.effective_policy(lf.load_policy(str(p)), "h")[1] == {
        "8443/tcp", "20-30/tcp", "53/udp"}


def test_invalid_yaml_is_a_value_error(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "p.yaml"
    p.write_text("a: [")
    with pytest.raises(ValueError):
        lf.load_policy(str(p))


def test_empty_defaults_do_not_manage_a_host():
    assert lf.effective_policy({"defaults": {}}, "h")[2] is False
    assert lf.effective_policy({"defaults": {"allow_services": []}}, "h")[2] is True


def test_policy_matches_an_ipv6_host_with_a_port():
    pol = {"hosts": {"fd00::1": {"allow_services": ["ssh"]}}}
    assert lf.effective_policy(pol, "admin@[fd00::1]:2222")[2]


# --- reading ----------------------------------------------------------------

def test_failed_query_is_not_an_empty_rule_set(tmp_path):
    h = FakeHost(tmp_path, ["service=ssh"], ["service=ssh"])
    assert h.discover(_policy())["facts"]["active_zones"] == "public trusted"
    for query in ("--list-services", "--permanent", "--get-default-zone"):
        (tmp_path / "broken").write_text(query)
        r = h.discover(_policy(["ssh"]))
        assert r["reachable"] is False and "could not be read" in r["error"]


def test_failed_state_is_not_a_missing_firewalld(tmp_path):
    h = FakeHost(tmp_path, [], [])
    (tmp_path / "state").write_text("253")
    assert h.discover(_policy())["reachable"] is False
    (tmp_path / "state").write_text("252")
    nft = tmp_path / "nft"
    nft.write_text("#!/bin/sh\necho 'table inet filter {'\n")
    nft.chmod(0o755)
    r = h.discover(_policy())
    assert r["backend"] == "nftables" and "table inet" in r["nft"] and not r["problems"]
    nft.write_text("#!/bin/sh\necho 'not permitted' >&2\nexit 1\n")
    assert "not permitted" in h.discover(_policy())["problems"][0]


def test_output_that_was_cut_off_is_a_failure():
    body = fixture("discover_web01.txt").split("===PERMANENT")[0]
    r = lf.host_record(Result("h", ok=True, stdout=body), policy(), "22/tcp", False)
    assert "cut off" in r["error"]


# --- apply: what the plan says, and nothing else ----------------------------

def test_the_port_of_the_session_is_guarded(monkeypatch, tmp_path):
    both = ["port=2222/tcp", "port=80/tcp"]
    h = FakeHost(tmp_path, both, both)
    h.env = {"SSH_CONNECTION": "10.0.0.1 5000 10.0.0.2 2222"}
    h.apply(monkeypatch, _policy(["https"]))
    assert h.rules() == {"port=2222/tcp", "service=https"}


def test_the_port_of_the_host_list_is_guarded_when_the_host_cannot_tell():
    assert lf.guarded_ports("22/tcp", {}, "2222") == ["22/tcp", "2222/tcp"]
    assert lf.guarded_ports("22/tcp", {"session_port": "22"}, "2222") == ["22/tcp"]


def test_force_acts_on_a_host_where_everything_is_blocked(monkeypatch, tmp_path):
    h = FakeHost(tmp_path, ["service=ssh"], ["service=ssh"])
    h.apply(monkeypatch, _policy(), force=True)
    assert h.rules() == set()


def test_changes_that_are_not_in_the_plan_are_left_alone(monkeypatch, tmp_path):
    h = FakeHost(tmp_path, ["service=ssh", "service=telnet"],
                 ["service=ssh", "service=telnet"])

    def opened():
        for mode in ("runtime", "permanent"):
            (tmp_path / mode / "port=5432_tcp").touch()
    res = h.apply(monkeypatch, _policy(["ssh"]), between=opened)
    assert res[0]["status"] == "applied"
    assert res[0]["not_in_plan"] == {"remove_ports": ["5432/tcp"]}
    assert h.rules() == {"service=ssh", "port=5432/tcp"}


def test_a_reload_that_would_do_more_than_the_plan_is_refused(monkeypatch, tmp_path):
    h = FakeHost(tmp_path, ["service=ssh", "service=telnet"], ["service=ssh"])
    res = h.apply(monkeypatch, _policy(["ssh"]),
                  between=(tmp_path / "permanent" / "port=5432_tcp").touch)
    assert res[0]["status"] == "plan_outdated" and "5432/tcp" in res[0]["error"]
    assert not (tmp_path / "reloads").exists()


def test_the_result_of_the_reload_is_checked():
    rec = {"policy": {"services": ["ssh", "https"], "ports": ["25/tcp"]}}
    entry = {"blocked": [], "live": ({"ssh", "telnet"}, {"20-30/tcp"}), "status": "applied"}
    lf._verify(entry, rec, {"remove_ports": ["20-30/tcp"]})
    assert entry["status"] == "verify_failed"
    assert entry["missing"] == ["https"] and entry["extra"] == ["telnet"]


def test_a_port_inside_an_allowed_range_needs_no_rule():
    args = ({"ssh"}, {"20-30/tcp", "25/tcp"}, {"ssh"}, {"20-30/tcp"}, {"ssh"}, {"20-30/tcp"})
    assert lf.change_count(lf.compute_changes(*args, ["22/tcp"], False)) == 0


def test_the_prompt_names_the_real_target_and_an_interruption_is_recorded(monkeypatch,
                                                                          tmp_path):
    asked = []

    def stop(prompt):
        asked.append(prompt)
        raise KeyboardInterrupt
    monkeypatch.setattr("builtins.input", stop)
    h = FakeHost(tmp_path, ["service=ssh"], ["service=ssh"])
    with pytest.raises(KeyboardInterrupt):
        h.apply(monkeypatch, _policy(["ssh", "https"]), yes=False)
    assert "Apply to web01 " in asked[0]
    doc = json.loads((tmp_path / "r.json").read_text())
    assert doc["hosts"][0]["status"] == "interrupted"


# --- command line and report ------------------------------------------------

def test_report_has_the_nftables_rules_and_the_name_of_the_list(tmp_path):
    from openpyxl import load_workbook
    r = rec("discover_nft.txt", "10.0.0.5")
    r["hostname"] = "x\x1b[31m"
    lf.write_report(str(tmp_path / "r.xlsx"), lf.build_plan([r], "p", "22/tcp"))
    wb = load_workbook(str(tmp_path / "r.xlsx"))
    assert wb["Summary"]["A2"].value == "10.0.0.5"
    assert any("tcp dport 22" in c.value for c in wb["nftables"]["B"])


def test_exit_codes_and_private_files(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "hosts").write_text("web01.hostname.loc\n")
    (tmp_path / "policy").write_text(fixture("policy.json"))
    good = Result("web01.hostname.loc", ok=True, stdout=fixture("discover_web01.txt"))
    dead = Result("web01.hostname.loc", ok=False, error="No route\x1b[2J")
    monkeypatch.setattr(lf, "run_fleet", lambda *a, **k: [good])
    base = ["-H", "hosts", "--policy", "policy"]
    assert lf.main(["discover"] + base) == 0
    for name in ("firewall_plan.json", "firewall_report.xlsx"):
        assert stat.S_IMODE(os.stat(name).st_mode) == 0o600
    monkeypatch.setattr(lf, "run_one", lambda *a: dead)
    apply = ["apply", "--plan", "firewall_plan.json", "-y"] + base
    assert lf.main(apply) == 3
    err = capsys.readouterr().err
    assert "revalidation failed: 1" in err and "\x1b" not in err
    monkeypatch.setattr(lf, "run_fleet", lambda *a, **k: [dead])
    assert lf.main(["discover"] + base) == 3
    assert lf.main(["discover", "-H", "missing", "--policy", "policy"]) == 2
    assert lf.main(["discover", "-H", "hosts", "--policy", "missing"]) == 2
    assert lf.main(["report", "--plan", "missing"]) == 2
    (tmp_path / "odd.json").write_text(json.dumps({"schema": lf.PLAN_SCHEMA, "hosts": []}))
    assert lf.main(["report", "--plan", "odd.json"]) == 2


# --- shared helpers ---------------------------------------------------------

def test_host_list_ipv6_and_refused_names(tmp_path):
    import ssh_exec
    p = tmp_path / "h"
    p.write_text("[fd00::1]:2222\nroot@fd00::2\nweb:22 # note\n-oProxyCommand=x\n")
    hosts = ssh_exec.parse_hosts(str(p))
    assert [(h["target"], h["user"], h["port"]) for h in hosts[:3]] == [
        ("fd00::1", None, "2222"), ("fd00::2", "root", None), ("web", None, "22")]
    assert ssh_exec.host_label(hosts[0]) == "[fd00::1]:2222"
    res = ssh_exec.run_one(hosts[3], "true", ssh_exec.SSHConfig(user="u"))
    assert not res.ok and "refused" in res.error


def test_caller_ssh_options_come_first():
    import ssh_exec
    cmd = ssh_exec._base_cmd({"target": "h"}, ssh_exec.SSHConfig(
        ssh_opts=["ConnectTimeout=30"]))
    assert cmd[1:3] == ["-o", "ConnectTimeout=30"]


def test_verify_sees_formulas_with_attributes(tmp_path):
    import zipfile
    import xlsx_safe
    p = tmp_path / "f.xlsx"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", '<c><f t="array" ref="A1">1</f></c>')
    assert xlsx_safe.verify(str(p)) == {"xl/worksheets/sheet1.xml": 1}
