"""Smoke test without nxc: validates parsers, the recon round, spray and JSON."""
import tempfile
from pathlib import Path

from arpeggio.core import Engagement
from arpeggio.nxcwrap import (recon, parse_shares, parse_rid_brute, parse_users,
                     parse_groups, parse_pass_pol, auth_ok, parse_pwned)
from arpeggio.mockrunner import (MockRunner, _SHARES, _RIDBRUTE, _LDAP_USERS,
                        _GROUPS, _PASSPOL, _SPRAY_OK)

print("== parsers ==")
shares = parse_shares(_SHARES)
assert any(s["name"] == "Data" and "WRITE" in s["permissions"] for s in shares), shares
assert any(s["name"] == "IPC$" and s["permissions"] == "READ" for s in shares), shares
print(f"shares: {[s['name'] for s in shares]}")

rids = parse_rid_brute(_RIDBRUTE)
names = {u["username"] for u in rids}
assert "svc_sql" in names and "jdoe" in names, names
assert "Domain Admins" not in names, "groups should not slip in"
assert all(u["rid"] for u in rids)
print(f"rid-brute users: {sorted(names)}")

lusers = parse_users(_LDAP_USERS)
lnames = {u["username"] for u in lusers}
assert {"Administrator", "jdoe", "svc_sql", "mwallace"} <= lnames, lnames
print(f"ldap users: {sorted(lnames)}")

groups = parse_groups(_GROUPS)
assert "Domain Admins" in groups and "Enterprise Admins" in groups, groups
print(f"groups: {groups}")

pol, thr = parse_pass_pol(_PASSPOL)
assert thr == "5", repr(thr)
assert "Minimum password length: 7" in pol
print(f"pass-pol threshold: {thr}")

assert auth_ok(_SHARES, "SMB")
assert parse_pwned(_SPRAY_OK)
print("auth_ok and Pwn3d OK")

print("\n== full recon (mock) ==")
with tempfile.TemporaryDirectory() as d:
    path = Path(d) / "eng.json"
    e = Engagement.load(path)
    summary = recon(e, MockRunner(), "10.10.11.45", log=lambda m: None)
    print("summary:", summary)
    assert e.domain == "corp.local", e.domain
    assert len(e.users) >= 4, list(e.users)
    assert any(s.name == "Data" for s in e.shares)
    assert e.lockout_threshold == "5"
    assert "Domain Admins" in e.groups
    assert len(e.runs) > 5

    print("\n== spray (mock) ==")
    e.add_cred("jdoe", "Summer2026!")
    e.add_cred("svc_sql", "wrongpass")
    from arpeggio.cli import Console
    c = Console(e, MockRunner())
    c.out = None  # no rich, for a clean test
    c.c_spray([])
    jdoe = next(x for x in e.creds if x.username == "jdoe")
    assert "10.10.11.45" in jdoe.valid_on, jdoe.valid_on
    assert "10.10.11.45" in jdoe.admin_on, jdoe.admin_on
    svc = next(x for x in e.creds if x.username == "svc_sql")
    assert svc.valid_on == [], svc.valid_on
    print("jdoe valid_on:", jdoe.valid_on, "admin_on:", jdoe.admin_on)

    print("\n== JSON roundtrip ==")
    e2 = Engagement.load(path)
    assert len(e2.users) == len(e.users)
    assert len(e2.creds) == len(e.creds)
    assert e2.lockout_threshold == "5"
    j = next(x for x in e2.creds if x.username == "jdoe")
    assert j.admin_on == ["10.10.11.45"]
    print("reloaded OK: users", len(e2.users), "creds", len(e2.creds))

    print("\n== authed enum + export (mock) ==")
    c.c_enum(["jdoe", "10.10.11.45"])
    # authenticated --users (real netexec table format) must be parsed now
    found = {u.username for u in e.users.values()}
    assert "alex.turner" in found and "svc_deploy" in found, found
    import json as _json
    from arpeggio.core import export_dir
    out = export_dir(e)
    assert (out / "usernames.txt").exists(), "usernames.txt not written"
    names = (out / "usernames.txt").read_text().split()
    assert "alex.turner" in names and "Administrator" in names, names
    sj = out / "shares-jdoe.json"
    assert sj.exists(), "shares-jdoe.json not written"
    data = _json.loads(sj.read_text())
    assert data["listed_by"] == "jdoe" and any(s["name"] == "Data" for s in data["shares"]), data
    print("exported:", sorted(p.name for p in out.glob('*')))

    print("\n== shares dump (smbclient command + dir layout) ==")
    from arpeggio.nxcwrap import build_smbclient_cmd
    pw = build_smbclient_cmd("10.0.0.1", "Data", "jdoe", "pass", False, "corp")
    assert pw[:2] == ["smbclient", "//10.0.0.1/Data"] and "-W" in pw and "corp" in pw
    assert "-U" in pw and "jdoe%pass" in pw and "--pw-nt-hash" not in pw, pw
    ph = build_smbclient_cmd("10.0.0.1", "Data", "jdoe", "aad3b:31d6", True, "")
    assert "jdoe%31d6" in ph and "--pw-nt-hash" in ph, ph
    print("smbclient cmd (pass):", " ".join(pw))
    print("smbclient cmd (hash):", " ".join(ph))

    # exercise the console path with a fake smbclient that just drops a file
    import os as _os, arpeggio.cli as _climod
    def _fake_dump(host, share, user, secret, is_hash, domain, dest, timeout=300):
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "flag.txt").write_text("loot\n")
        return {"ok": True, "error": None, "cmd": ["smbclient", f"//{host}/{share}"],
                "output": "getting file flag.txt", "returncode": 0}
    _climod.smb_dump = _fake_dump
    cwd0 = _os.getcwd()
    _os.chdir(d)                      # don't litter the repo
    try:
        c.c_shares_dump(["Data"])
        landed = Path(d) / "shares" / "Data" / "flag.txt"
        assert landed.exists(), "dump did not create ./shares/Data/flag.txt"
        print("dumped to:", landed)
    finally:
        _os.chdir(cwd0)

print("\nALL OK")
