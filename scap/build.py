#!/usr/bin/env python3
"""Build an OpenSCAP source datastream for Arch Linux from rules/arch.yml.

Output (in --out-dir, default: this directory):
  ssg-arch-xccdf.xml  XCCDF 1.2 benchmark (rules, groups, profiles)
  ssg-arch-oval.xml   OVAL 5.11 definitions (checks and platform tests)
  ssg-arch-ds.xml     SCAP source datastream composed by `oscap ds sds-compose`

The datastream is what PatchMon serves to agents. Rule, profile and benchmark
IDs use the xccdf_org.ssgproject.* namespace (the agent's result parser expects
it). Profiles are xccdf_org.patchmon.cis-arch_profile_level{1,2}_server: on an
OS without a built-in mapping the agent matches the text after "_profile_"
against the requested profile, and its scheduled scan requests level1_server.

Requires: python3 with PyYAML, and oscap (openscap) for composing/validating.
"""
import argparse
import datetime as dt
import os
import re
import shutil
import subprocess
import sys
from xml.sax.saxutils import escape, quoteattr

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
NS_RULE = "xccdf_org.ssgproject.content_rule_"
NS_GROUP = "xccdf_org.ssgproject.content_group_"
# Profile IDs shorten (text after "_profile_") to exactly the names PatchMon's
# scheduler requests (level1_server / level2_server); "cis" in the namespace makes
# the agent categorise them as CIS profiles.
NS_PROFILE = "xccdf_org.patchmon.cis-arch_profile_"
OVAL_NS = "io.github.ebal.patchmon"
OVAL_FILE = "ssg-arch-oval.xml"
OVAL_SYSTEM = "http://oval.mitre.org/XMLSchema/oval-definitions-5"

PERM_BITS = [  # (oval entity, octal bit) in OVAL file_state order
    ("suid", 0o4000), ("sgid", 0o2000), ("sticky", 0o1000),
    ("uread", 0o400), ("uwrite", 0o200), ("uexec", 0o100),
    ("gread", 0o040), ("gwrite", 0o020), ("gexec", 0o010),
    ("oread", 0o004), ("owrite", 0o002), ("oexec", 0o001),
]

SYSCTL_FILES = r"^/(etc|run|usr/lib|usr/local/lib)/sysctl\.d/[^/]+\.conf$|^/etc/sysctl\.conf$"
MODPROBE_FILES = r"^/(etc|run|usr/lib|usr/local/lib)/modprobe\.d/[^/]+\.conf$"


def esc(text):
    return escape(str(text).strip())


def re_escape_literal(s):
    return "".join("\\" + c if c in r".^$*+?()[]{}|\/" else c for c in s)


class Oval:
    """Accumulates OVAL definitions, tests, objects and states."""

    def __init__(self):
        self.n = {"def": 0, "tst": 0, "obj": 0, "ste": 0}
        self.defs, self.tests, self.objects, self.states = [], [], [], []

    def _id(self, kind):
        self.n[kind] += 1
        return f"oval:{OVAL_NS}:{kind}:{self.n[kind]}"

    # ---- low-level builders ------------------------------------------------
    def obj(self, tag, body):
        oid = self._id("obj")
        self.objects.append(f'<{tag} id="{oid}" version="1">{body}</{tag}>')
        return oid

    def state(self, tag, body):
        sid = self._id("ste")
        self.states.append(f'<{tag} id="{sid}" version="1">{body}</{tag}>')
        return sid

    def test(self, tag, comment, obj_id, state_id=None, check="all",
             existence="at_least_one_exists"):
        tid = self._id("tst")
        st = f'<{tag.split(":")[0]}:state state_ref="{state_id}"/>' if state_id else ""
        self.tests.append(
            f'<{tag} id="{tid}" version="1" check={quoteattr(check)} '
            f'check_existence={quoteattr(existence)} comment={quoteattr(comment)}>'
            f'<{tag.split(":")[0]}:object object_ref="{obj_id}"/>{st}</{tag}>')
        return tid

    def definition(self, klass, title, description, criteria_xml):
        did = self._id("def")
        self.defs.append(
            f'<definition class="{klass}" id="{did}" version="1"><metadata>'
            f'<title>{esc(title)}</title><affected family="unix"><platform>Arch Linux</platform></affected>'
            f'<description>{esc(description)}</description></metadata>{criteria_xml}</definition>')
        return did

    # ---- primitive checks (each returns a criteria/criterion XML snippet) ----
    @staticmethod
    def criterion(tid, comment, negate=False):
        neg = ' negate="true"' if negate else ""
        return f'<criterion test_ref="{tid}" comment={quoteattr(comment)}{neg}/>'

    def _tfc_object(self, c):
        if "path" in c:
            fp = f"<ind:filepath>{esc(c['path'])}</ind:filepath>"
        else:
            fp = f'<ind:filepath operation="pattern match">{esc(c["path_pattern"])}</ind:filepath>'
        return self.obj(
            "ind:textfilecontent54_object",
            fp + f'<ind:pattern operation="pattern match">{esc(c["pattern"])}</ind:pattern>'
                 '<ind:instance datatype="int" operation="greater than or equal">1</ind:instance>')

    def file_regex(self, c, label):
        """Pattern must be present (expect: present) or absent (expect: absent)."""
        oid = self._tfc_object(c)
        present = c.get("expect", "present") == "present"
        tid = self.test("ind:textfilecontent54_test", label, oid,
                        existence="at_least_one_exists" if present else "none_exist")
        return self.criterion(tid, label)

    def file_number(self, c, label):
        """Captured number in (all) matching lines must satisfy op/value; at least one line required."""
        ops = {"lte": "less than or equal", "gte": "greater than or equal", "eq": "equals",
               "lt": "less than", "gt": "greater than"}
        oid = self._tfc_object(c)
        sid = self.state("ind:textfilecontent54_state",
                         f'<ind:subexpression datatype="int" operation="{ops[c["op"]]}">{int(c["value"])}</ind:subexpression>')
        crits = [self.criterion(self.test("ind:textfilecontent54_test", label, oid, sid,
                                          existence="at_least_one_exists"), label)]
        if "min" in c:  # optional lower bound on the same lines
            sid2 = self.state("ind:textfilecontent54_state",
                              f'<ind:subexpression datatype="int" operation="greater than or equal">{int(c["min"])}</ind:subexpression>')
            crits.append(self.criterion(self.test("ind:textfilecontent54_test", label + " (min)", oid, sid2,
                                                  existence="at_least_one_exists"), label + " (min)"))
        return crits[0] if len(crits) == 1 else f'<criteria operator="AND">{"".join(crits)}</criteria>'

    def file_perms(self, c, label):
        oid = self._file_object(c)
        body = ""
        if "group" in c:
            body += f'<unix:group_id datatype="int">{int(c["group"])}</unix:group_id>'
        if "owner" in c:
            body += f'<unix:user_id datatype="int">{int(c["owner"])}</unix:user_id>'
        if "max_mode" in c:
            allowed = int(str(c["max_mode"]), 8)
            for name, bit in PERM_BITS:
                if not allowed & bit:
                    body += f'<unix:{name} datatype="boolean">false</unix:{name}>'
        sid = self.state("unix:file_state", body)
        existence = "any_exist" if c.get("optional") else "at_least_one_exists"
        tid = self.test("unix:file_test", label, oid, sid, existence=existence)
        return self.criterion(tid, label)

    def _file_object(self, c):
        # Directories need <path> plus a nil <filename>; <filepath> only matches files.
        if c.get("dir"):
            if "path" in c:
                p = f"<unix:path>{esc(c['path'])}</unix:path>"
            else:
                p = f'<unix:path operation="pattern match">{esc(c["path_pattern"])}</unix:path>'
            return self.obj("unix:file_object", p + '<unix:filename xsi:nil="true"/>')
        if "path" in c:
            return self.obj("unix:file_object", f"<unix:filepath>{esc(c['path'])}</unix:filepath>")
        return self.obj("unix:file_object",
                        f'<unix:filepath operation="pattern match">{esc(c["path_pattern"])}</unix:filepath>')

    def file_exists(self, c, label):
        return self.criterion(self.test("unix:file_test", label, self._file_object(c),
                                        existence="at_least_one_exists"), label)

    def file_absent(self, c, label):
        return self.criterion(self.test("unix:file_test", label, self._file_object(c),
                                        existence="none_exist"), label)

    def sysctl(self, c, label):
        # `value` is an exact value; `allowed` is a regex alternation such as '1|2'.
        name = c["name"]
        allowed = c.get("allowed", re_escape_literal(str(c.get("value", ""))))
        oid = self.obj("unix:sysctl_object", f"<unix:name>{esc(name)}</unix:name>")
        sid = self.state("unix:sysctl_state",
                         f'<unix:value operation="pattern match">^({esc(allowed)})$</unix:value>')
        runtime = self.criterion(self.test("unix:sysctl_test", f"{label} (runtime)", oid, sid), f"{label} (runtime)")
        # No persistent config may set a different value (a reboot would undo the runtime value).
        key = re_escape_literal(name)
        bad = self.file_regex({"path_pattern": SYSCTL_FILES,
                               "pattern": rf"^\s*{key}\s*=\s*(?!({allowed})\s*$)\S+",
                               "expect": "absent"}, f"{label} (no conflicting sysctl.d setting)")
        return f'<criteria operator="AND">{runtime}{bad}</criteria>'

    def mount_option(self, c, label):
        oid = self.obj("linux:partition_object", f"<linux:mount_point>{esc(c['mount'])}</linux:mount_point>")
        sid = self.state("linux:partition_state",
                         f'<linux:mount_options datatype="string" entity_check="at least one" operation="equals">{esc(c["option"])}</linux:mount_options>')
        existence = "at_least_one_exists" if c.get("required", False) else "any_exist"
        return self.criterion(self.test("linux:partition_test", label, oid, sid, existence=existence), label)

    def partition(self, c, label):
        oid = self.obj("linux:partition_object", f"<linux:mount_point>{esc(c['mount'])}</linux:mount_point>")
        return self.criterion(self.test("linux:partition_test", label, oid, existence="at_least_one_exists"), label)

    def modprobe_disabled(self, c, label):
        m = re.sub(r"[-_]", "[-_]", c["module"])  # modprobe treats - and _ the same
        inst = self.file_regex({"path_pattern": MODPROBE_FILES,
                                "pattern": rf"^\s*install\s+{m}\s+(/usr)?/bin/(false|true)\s*$"},
                               f"{label} (install /bin/false)")
        black = self.file_regex({"path_pattern": MODPROBE_FILES, "pattern": rf"^\s*blacklist\s+{m}\s*$"},
                                f"{label} (blacklist)")
        return f'<criteria operator="AND">{inst}{black}</criteria>'

    def _unit_test(self, unit, prop, value, label, negate_value=False, existence="at_least_one_exists"):
        oid = self.obj("linux:systemdunitproperty_object",
                       f"<linux:unit>{esc(unit)}</linux:unit><linux:property>{esc(prop)}</linux:property>")
        op = "not equal" if negate_value else "equals"
        sid = self.state("linux:systemdunitproperty_state", f'<linux:value operation="{op}">{esc(value)}</linux:value>')
        return self.test("linux:systemdunitproperty_test", label, oid, sid, existence=existence)

    def service_active(self, c, label):
        crits = [self.criterion(self._unit_test(u, "ActiveState", "active", f"{u} is active"), f"{u} is active")
                 for u in c["units"]]
        op = "OR" if c.get("any", True) else "AND"
        return f'<criteria operator="{op}">{"".join(crits)}</criteria>'

    def service_inactive(self, c, label):
        crits = [self.criterion(self._unit_test(u, "ActiveState", "active", f"{u} is not active",
                                                negate_value=True, existence="any_exist"), f"{u} is not active")
                 for u in c["units"]]
        return f'<criteria operator="AND">{"".join(crits)}</criteria>'

    def _pkg_test(self, pkg, label, installed):
        p = re_escape_literal(pkg)
        oid = self.obj("unix:file_object",
                       f'<unix:path operation="pattern match">^/var/lib/pacman/local/{esc(p)}-[^-/]+-[^-/]+$</unix:path>'
                       "<unix:filename>desc</unix:filename>")
        return self.test("unix:file_test", label, oid,
                         existence="at_least_one_exists" if installed else "none_exist")

    def package_installed(self, c, label):
        crits = [self.criterion(self._pkg_test(p, f"package {p} is installed", True), f"package {p} is installed")
                 for p in c["packages"]]
        op = "OR" if c.get("any", False) else "AND"
        return f'<criteria operator="{op}">{"".join(crits)}</criteria>'

    def package_absent(self, c, label):
        crits = [self.criterion(self._pkg_test(p, f"package {p} is not installed", False),
                                f"package {p} is not installed") for p in c["packages"]]
        return f'<criteria operator="AND">{"".join(crits)}</criteria>'

    def composite(self, c, label):
        op = "AND" if c["type"] == "all" else "OR"
        inner = "".join(self.build(sub, f"{label} [{i}]") for i, sub in enumerate(c["checks"]))
        neg = ' negate="true"' if c.get("negate") else ""
        return f'<criteria operator="{op}"{neg}>{inner}</criteria>'

    def build(self, c, label):
        fn = {"file_regex": self.file_regex, "file_number": self.file_number, "file_perms": self.file_perms,
              "file_exists": self.file_exists, "file_absent": self.file_absent,
              "sysctl": self.sysctl, "mount_option": self.mount_option, "partition": self.partition,
              "modprobe_disabled": self.modprobe_disabled, "service_active": self.service_active,
              "service_inactive": self.service_inactive, "package_installed": self.package_installed,
              "package_absent": self.package_absent, "all": self.composite, "any": self.composite}[c["type"]]
        return fn(c, c.get("comment", label))

    def check_definition(self, klass, title, description, check):
        xml = self.build(check, title)
        if not xml.startswith("<criteria"):
            xml = f'<criteria operator="AND">{xml}</criteria>'
        return self.definition(klass, title, description, xml)

    def render(self, product, timestamp):
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
            'xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5" '
            'xmlns:ind="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" '
            'xmlns:unix="http://oval.mitre.org/XMLSchema/oval-definitions-5#unix" '
            'xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n'
            f'<generator><oval:product_name>{esc(product)}</oval:product_name>'
            '<oval:schema_version>5.11.2</oval:schema_version>'
            f'<oval:timestamp>{timestamp}</oval:timestamp></generator>\n'
            '<definitions>\n' + "\n".join(self.defs) + '\n</definitions>\n'
            '<tests>\n' + "\n".join(self.tests) + '\n</tests>\n'
            '<objects>\n' + "\n".join(self.objects) + '\n</objects>\n'
            '<states>\n' + "\n".join(self.states) + '\n</states>\n'
            '</oval_definitions>\n')


def text_block(tag, text):
    return f"<{tag}>{esc(text)}</{tag}>" if text else ""


def build(spec, out_dir, version_date):
    oval = Oval()
    bench = spec["benchmark"]

    # Platforms (CPE applicability language, checked by OVAL inventory definitions).
    platform_xml = []
    for pid, p in spec["platforms"].items():
        did = oval.check_definition("inventory", p["title"], p["title"], p["check"])
        platform_xml.append(
            f'<cpe-lang:platform id="{pid}"><cpe-lang:title xml:lang="en-US">{esc(p["title"])}</cpe-lang:title>'
            '<cpe-lang:logical-test operator="AND" negate="false">'
            f'<cpe-lang:check-fact-ref system="{OVAL_SYSTEM}" href="{OVAL_FILE}" id-ref="{did}"/>'
            '</cpe-lang:logical-test></cpe-lang:platform>')

    # Profiles: level N selects every rule with level <= N.
    profiles = spec["profiles"]
    selected = {pid: [] for pid in profiles}
    seen = set()
    groups_xml = []
    for g in spec["groups"]:
        rules_xml = []
        for r in g["rules"]:
            rid = r["id"]
            if rid in seen:
                sys.exit(f"duplicate rule id: {rid}")
            seen.add(rid)
            did = oval.check_definition("compliance", r["title"], r.get("description", r["title"]), r["check"])
            for pid, p in profiles.items():
                if r["level"] <= p["level"]:
                    selected[pid].append(rid)
            refs = "".join(
                f'<reference href="https://github.com/ComplianceAsCode/content">{esc(ref)}</reference>'
                for ref in ([r.get("ssg", rid)] if r.get("ssg", rid) else []))
            plat = f'<platform idref="#{r["platform"]}"/>' if r.get("platform") else ""
            rules_xml.append(
                f'<Rule id="{NS_RULE}{rid}" selected="false" severity="{r.get("severity", "medium")}">'
                f'{text_block("title", r["title"])}{text_block("description", r.get("description", ""))}'
                f'{refs}{text_block("rationale", r.get("rationale", ""))}{plat}'
                f'{text_block("fixtext", r.get("fixtext", ""))}'
                f'<check system="{OVAL_SYSTEM}"><check-content-ref href="{OVAL_FILE}" name="{did}"/></check>'
                '</Rule>')
        groups_xml.append(
            f'<Group id="{NS_GROUP}{g["id"]}">{text_block("title", g["title"])}'
            f'{text_block("description", g.get("description", g["title"]))}{"".join(rules_xml)}</Group>')

    profiles_xml = []
    for pid, p in profiles.items():
        sel = "".join(f'<select idref="{NS_RULE}{rid}" selected="true"/>' for rid in selected[pid])
        profiles_xml.append(f'<Profile id="{NS_PROFILE}{pid}">{text_block("title", p["title"])}'
                            f'{text_block("description", p["description"])}{sel}</Profile>')

    xccdf = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" '
        'xmlns:cpe-lang="http://cpe.mitre.org/language/2.0" '
        f'id="xccdf_org.ssgproject.content_benchmark_{bench["id"]}" resolved="1" xml:lang="en-US" style="SCAP_1.2">\n'
        f'<status date="{version_date}">draft</status>'
        f'{text_block("title", bench["title"])}{text_block("description", bench["description"])}'
        '<cpe-lang:platform-specification>' + "".join(platform_xml) + '</cpe-lang:platform-specification>'
        f'<platform idref="#{bench["platform"]}"/>'
        f'<version>{esc(bench["version"])}</version>'
        '\n'
        + "\n".join(profiles_xml) + "\n" + "\n".join(groups_xml) + "\n</Benchmark>\n")

    os.makedirs(out_dir, exist_ok=True)
    xccdf_path = os.path.join(out_dir, "ssg-arch-xccdf.xml")
    oval_path = os.path.join(out_dir, OVAL_FILE)
    with open(xccdf_path, "w") as f:
        f.write(xccdf)
    with open(oval_path, "w") as f:
        f.write(oval.render(bench["title"], dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")))
    counts = {pid: len(v) for pid, v in selected.items()}
    return xccdf_path, oval_path, len(seen), counts


def compose_datastream(xccdf_path, oval_path, ds_path):
    """Wrap the XCCDF and OVAL files in a SCAP 1.3 source datastream.

    Equivalent to `oscap ds sds-compose`, which Arch's openscap build lacks.
    The catalog maps the OVAL href used by the XCCDF checks and CPE platform
    tests (ssg-arch-oval.xml) to the OVAL component inside the datastream.
    """
    ns = "scap_io.github.ebal.patchmon"
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")

    def body(path):
        with open(path) as f:
            text = f.read()
        return text.split("?>", 1)[1].strip() if text.startswith("<?xml") else text

    xccdf_name, oval_name = os.path.basename(xccdf_path), os.path.basename(oval_path)
    ds = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<ds:data-stream-collection xmlns:ds="http://scap.nist.gov/schema/scap/source/1.2" '
        'xmlns:xlink="http://www.w3.org/1999/xlink" xmlns:cat="urn:oasis:names:tc:entity:xmlns:xml:catalog" '
        f'id="{ns}_collection_from_xccdf_{xccdf_name}" schematron-version="1.3">\n'
        f'<ds:data-stream id="{ns}_datastream_from_xccdf_{xccdf_name}" scap-version="1.3" use-case="OTHER">\n'
        f'<ds:checklists><ds:component-ref id="{ns}_cref_{xccdf_name}" xlink:href="#{ns}_comp_{xccdf_name}">'
        f'<cat:catalog><cat:uri name="{oval_name}" uri="#{ns}_cref_{oval_name}"/></cat:catalog>'
        '</ds:component-ref></ds:checklists>\n'
        f'<ds:checks><ds:component-ref id="{ns}_cref_{oval_name}" xlink:href="#{ns}_comp_{oval_name}"/></ds:checks>\n'
        '</ds:data-stream>\n'
        f'<ds:component id="{ns}_comp_{oval_name}" timestamp="{ts}">\n{body(oval_path)}\n</ds:component>\n'
        f'<ds:component id="{ns}_comp_{xccdf_name}" timestamp="{ts}">\n{body(xccdf_path)}\n</ds:component>\n'
        '</ds:data-stream-collection>\n')
    with open(ds_path, "w") as f:
        f.write(ds)


def run(cmd, cwd):
    print("+", " ".join(cmd))
    subprocess.run(cmd, cwd=cwd, check=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rules", default=os.path.join(HERE, "rules", "arch.yml"))
    ap.add_argument("--out-dir", default=HERE)
    ap.add_argument("--no-compose", action="store_true", help="only write XCCDF/OVAL, skip oscap")
    args = ap.parse_args()

    with open(args.rules) as f:
        spec = yaml.safe_load(f)
    today = dt.date.today().isoformat()
    xccdf_path, oval_path, nrules, counts = build(spec, args.out_dir, today)
    print(f"rules: {nrules}  profiles: {counts}")
    if args.no_compose:
        return
    if not shutil.which("oscap"):
        sys.exit("oscap not found: install openscap to compose the datastream")
    ds = os.path.join(args.out_dir, "ssg-arch-ds.xml")
    run(["oscap", "oval", "validate", os.path.basename(oval_path)], args.out_dir)
    run(["oscap", "xccdf", "validate", os.path.basename(xccdf_path)], args.out_dir)
    compose_datastream(xccdf_path, oval_path, ds)
    run(["oscap", "ds", "sds-validate", os.path.basename(ds)], args.out_dir)
    run(["oscap", "info", "--profiles", os.path.basename(ds)], args.out_dir)
    print(f"wrote {ds}")


if __name__ == "__main__":
    main()
