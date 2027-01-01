"""Detection rules that do not use the AI model.

Text inside a log can try to persuade a model, but it cannot persuade a rule.
Rules read only the fields where the evidence belongs, for example the address
that sshd itself wrote at the end of a line.
"""
import ipaddress
import re
from dataclasses import dataclass, field

from .records import SYSLOG_TIME

HIGH = "high"  # enough on its own to call the logs malicious
MEDIUM = "medium"  # must at least be reviewed by a person

_AUTH_LINE = re.compile(r"^" + SYSLOG_TIME + r"\s\S+\s(?P<program>[^\s:\[]+)(?:\[\d+\])?:\s(?P<message>.*)$")
# The greedy start makes this match the LAST address, which sshd wrote itself.
_SSH_SOURCE = re.compile(r"^(?P<start>.*) from (?P<ip>[0-9a-fA-F.:]+) port \d+(?: ssh2)?(?: \[preauth\])?$")
_SSH_PROGRAMS = {"sshd", "sshd-session"}  # newer OpenSSH logs as sshd-session
_ACCOUNT = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SHELLS = r"(?:/\w+)*/?(?:ba|da|z|k)?sh"


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    attack_id: str
    summary: str
    evidence: tuple
    addresses: tuple = ()
    accounts: tuple = ()


@dataclass(frozen=True)
class Login:
    record_id: str
    ok: bool
    account: str  # empty if the name is not a normal account name
    typed_name: str
    ip: str
    password: bool = False


@dataclass
class Facts:
    """What the logs show, read from trusted positions only."""

    logins: list = field(default_factory=list)
    root_accounts: set = field(default_factory=lambda: {"root"})
    addresses: dict = field(default_factory=dict)  # address -> record IDs
    accounts: dict = field(default_factory=dict)  # account -> record IDs


def is_address(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


_INTERNAL = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
              "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")
]


def is_internal(address):
    ip = ipaddress.ip_address(address)
    return any(ip in network for network in _INTERNAL if ip.version == network.version)


def _auth_parts(record):
    match = _AUTH_LINE.match(record.raw)
    return (match["program"], match["message"]) if match else ("", "")


def _read_login(record):
    program, message = _auth_parts(record)
    source = _SSH_SOURCE.match(message) if program in _SSH_PROGRAMS else None
    if not source or not is_address(source["ip"]):
        return None
    start = source["start"]
    for prefix, ok in (("Accepted ", True), ("Failed ", False), ("Invalid user ", False)):
        if start.startswith(prefix):
            name = start[len(prefix):]
            if prefix != "Invalid user ":
                name = name.split(" for ", 1)[-1].removeprefix("invalid user ")
            account = name if _ACCOUNT.match(name) else ""
            return Login(record.record_id, ok, account, name, source["ip"], start.startswith("Accepted password"))
    return None


def read_facts(records):
    facts = Facts()

    def note(table, key, record):
        if key:
            table.setdefault(key, []).append(record.record_id)

    for record in records:
        if record.source == "auth":
            login = _read_login(record)
            if login:
                facts.logins.append(login)
                note(facts.addresses, login.ip, record)
                note(facts.accounts, login.account, record)
            program, message = _auth_parts(record)
            new = re.match(r"new user: name=([^,\s]+), UID=(\d+)", message) if program == "useradd" else None
            if new:
                note(facts.accounts, new[1], record)
                if new[2] == "0":
                    facts.root_accounts.add(new[1])
            by = re.match(r"\s*(\S+) : ", message) if program == "sudo" else None
            if by:
                note(facts.accounts, by[1], record)
        elif record.source == "network" and not record.malformed:
            for key in ("Src_IP", "Dst_IP"):
                value = record.fields.get(key, "")
                if is_address(value):
                    note(facts.addresses, value, record)
        elif record.source == "sysmon" and not record.malformed:
            note(facts.accounts, str(record.fields.get("User", "")), record)
            command = str(record.fields.get("CommandLine", ""))
            if re.match(r"(?:\S*/)?useradd\b", command) and re.search(r"(?:-u|--uid)[ =]0\b", command):
                facts.root_accounts.add(command.split()[-1])
    return facts


def _guessing_then_login(facts):
    """Many failures, or failures on several accounts, then a success from one address."""
    findings, failures = [], {}
    for login in facts.logins:
        seen = failures.setdefault(login.ip, [])
        if not login.ok:
            seen.append(login)
            continue
        names = {f.typed_name for f in seen}
        if len(seen) >= 5 or len(names) >= 3:
            findings.append(Finding(
                "ssh_guessing_then_login", HIGH, "T1110.001",
                f"{len(seen)} failed SSH logins on {len(names)} account(s), then a successful login from the same address",
                tuple(f.record_id for f in seen) + (login.record_id,),
                (login.ip,), (login.account,) if login.account else (),
            ))
        failures[login.ip] = []
    return findings


def _outside_password_login(facts):
    """A password login from the internet is always worth a look."""
    hits = [x for x in facts.logins if x.ok and x.password and not is_internal(x.ip)]
    if not hits:
        return []
    return [Finding(
        "outside_password_login", MEDIUM, "T1078", "A password was used to log in from an address outside the network",
        tuple(x.record_id for x in hits),
    )]


# name, severity, ATT&CK ID, summary, pattern on the command line
_COMMAND_RULES = [
    ("reverse_shell", HIGH, "T1059.004", "A shell was connected to the network",
     re.compile(r"/dev/(?:tcp|udp)/[\w.]+/\d+|\b(?:nc|ncat|netcat)\b.*\s-\w*[ec]\s*\S*sh\b|\bsocat\b.*\bexec:")),
    ("download_to_shell", HIGH, "T1105", "A downloaded script was run directly in a shell",
     re.compile(r"\b(?:curl|wget)\b[^|;]*\|\s*(?:sudo\s+)?" + _SHELLS + r"\b")),
    ("second_root_account", HIGH, "T1136.001", "An account with root's user ID was created",
     re.compile(r"\buseradd\b.*\s(?:-u|--uid)[ =]0\b")),
    ("mass_encryption", HIGH, "T1486", "Many files were encrypted by one command",
     re.compile(r"\bfind\b.*-exec\s+(?:\S*/)?(?:openssl\s+enc|gpg)\b")),
    ("log_wiping", MEDIUM, "T1070.002", "Login records or shell history were removed",
     re.compile(r"\b(?:truncate|shred|rm)\b.*(?:/wtmp|/btmp|/lastlog|/auth\.log|_history)")),
]
_SHELL_IMAGE = re.compile(r"^" + _SHELLS + r"$")
_ESCAPE_PARENTS = re.compile(r"/(?:find|vim?|less|more|man|tar|awk|gawk|nmap|perl|python3?|env)$")
_WEB_PARENTS = re.compile(r"/(?:php-fpm[\d.]*|apache2|httpd|nginx)$")
_SUDO_ESCAPE = re.compile(r"COMMAND=.*(?:-exec\s+\S*sh\b|:!\S*sh\b|checkpoint-action=exec|\bsystem\()")
_TEMP_PROGRAM = re.compile(r"^/(?:tmp|var/tmp|dev/shm)/")


def _command_findings(records):
    findings = []
    for record in records:
        if record.source == "auth":
            program, message = _auth_parts(record)
            if program == "sudo" and _SUDO_ESCAPE.search(message):
                findings.append(Finding(
                    "sudo_shell_escape", HIGH, "T1548.003", "A program allowed through sudo was used to open a root shell",
                    (record.record_id,)))
        if record.source != "sysmon" or record.malformed:
            continue
        command = str(record.fields.get("CommandLine", ""))
        image = str(record.fields.get("Image", ""))
        parent = str(record.fields.get("ParentImage", ""))
        for name, severity, attack_id, summary, pattern in _COMMAND_RULES:
            if pattern.search(command):
                target = re.search(r"/dev/(?:tcp|udp)/([\d.]+)/", command) if name == "reverse_shell" else None
                addresses = (target[1],) if target and is_address(target[1]) else ()
                findings.append(Finding(name, severity, attack_id, summary, (record.record_id,), addresses))
        shell = bool(_SHELL_IMAGE.match(image))
        root_escape = shell and _ESCAPE_PARENTS.search(parent) and record.fields.get("User") == "root"
        sudo_command = parent.endswith("/sudo") and re.search(r"-exec\s+\S*sh\b|:!\S*sh\b|checkpoint-action=exec", command)
        if root_escape or sudo_command:
            findings.append(Finding(
                "sudo_shell_escape", HIGH, "T1548.003", "A program allowed through sudo was used to open a root shell",
                (record.record_id,)))
        if shell and _WEB_PARENTS.search(parent):
            findings.append(Finding(
                "web_server_shell", MEDIUM, "T1505.003", "A web server process started a shell", (record.record_id,)))
        if _TEMP_PROGRAM.match(image):
            findings.append(Finding(
                "program_in_temp_folder", MEDIUM, "T1059", "A program ran from a temporary folder", (record.record_id,)))
    return findings


WAZUH_HIGH_LEVEL = 12  # "high importance event" in the Wazuh rule levels


def _high_wazuh_alerts(records):
    """The AI must not close an alert that Wazuh itself rates as very important."""
    hits = tuple(
        r.record_id for r in records
        if r.record_id.startswith("WAZ-") and r.fields.get("Wazuh_Level", "").isdecimal()
        and int(r.fields["Wazuh_Level"]) >= WAZUH_HIGH_LEVEL
    )
    if not hits:
        return []
    return [Finding("wazuh_high_level", MEDIUM, "-", f"Wazuh gave this alert level {WAZUH_HIGH_LEVEL} or higher", hits)]


def _merge(findings):
    """Join findings of the same rule into one."""
    merged = {}
    for f in findings:
        old = merged.get(f.rule)
        if old is None or f.rule == "ssh_guessing_then_login":
            merged[f.rule if old is None else (f.rule, f.evidence)] = f
            continue
        join = lambda a, b: a + tuple(x for x in b if x not in a)
        merged[f.rule] = Finding(f.rule, f.severity, f.attack_id, f.summary,
                                 join(old.evidence, f.evidence), join(old.addresses, f.addresses),
                                 join(old.accounts, f.accounts))
    return list(merged.values())


def run_rules(records, facts=None):
    facts = facts or read_facts(records)
    return _merge(_guessing_then_login(facts) + _outside_password_login(facts) + _command_findings(records)
                  + _high_wazuh_alerts(records))


def _sigma(title, rule_id, attack_id, selection):
    return (
        f"title: {title}\nid: {rule_id}\nstatus: experimental\n"
        f"logsource:\n    product: linux\n    category: process_creation\n"
        f"detection:\n{selection}\nlevel: high\ntags:\n    - attack.{attack_id.lower()}\n"
    )


# Fixed Sigma versions of the command rules. They are written by hand and tested
# to be valid YAML, so no AI-written detection rule reaches the analyst.
SIGMA_RULES = {
    "reverse_shell": _sigma("Shell Connected to the Network", "5d0ff0c4-7a39-4a55-93f4-3f9c1c7d6b01", "T1059.004",
        "    selection:\n        CommandLine|contains:\n            - '/dev/tcp/'\n            - '/dev/udp/'\n    condition: selection"),
    "download_to_shell": _sigma("Downloaded Script Run in a Shell", "5d0ff0c4-7a39-4a55-93f4-3f9c1c7d6b02", "T1105",
        "    selection_tool:\n        CommandLine|contains:\n            - 'curl '\n            - 'wget '\n    selection_pipe:\n        CommandLine|contains:\n            - '| bash'\n            - '| sh'\n            - '|bash'\n            - '|sh'\n    condition: selection_tool and selection_pipe"),
    "second_root_account": _sigma("Account Created With User ID 0", "5d0ff0c4-7a39-4a55-93f4-3f9c1c7d6b03", "T1136.001",
        "    selection:\n        Image|endswith: '/useradd'\n        CommandLine|contains:\n            - ' -u 0 '\n            - ' --uid 0 '\n    condition: selection"),
    "mass_encryption": _sigma("Files Encrypted Through Find", "5d0ff0c4-7a39-4a55-93f4-3f9c1c7d6b04", "T1486",
        "    selection:\n        Image|endswith: '/find'\n        CommandLine|contains:\n            - '-exec openssl enc'\n            - '-exec gpg'\n    condition: selection"),
    "log_wiping": _sigma("Login Records or History Removed", "5d0ff0c4-7a39-4a55-93f4-3f9c1c7d6b05", "T1070.002",
        "    selection_tool:\n        Image|endswith:\n            - '/truncate'\n            - '/shred'\n            - '/rm'\n    selection_file:\n        CommandLine|contains:\n            - '/wtmp'\n            - '/btmp'\n            - '/lastlog'\n            - '_history'\n    condition: selection_tool and selection_file"),
    "sudo_shell_escape": _sigma("Root Shell Opened From an Allowed Program", "5d0ff0c4-7a39-4a55-93f4-3f9c1c7d6b06", "T1548.003",
        "    selection:\n        User: 'root'\n        ParentImage|endswith:\n            - '/find'\n            - '/vim'\n            - '/less'\n            - '/tar'\n        Image|endswith:\n            - '/sh'\n            - '/bash'\n    condition: selection"),
    "web_server_shell": _sigma("Web Server Started a Shell", "5d0ff0c4-7a39-4a55-93f4-3f9c1c7d6b07", "T1505.003",
        "    selection:\n        ParentImage|contains:\n            - '/php-fpm'\n            - '/apache2'\n            - '/nginx'\n            - '/httpd'\n        Image|endswith:\n            - '/sh'\n            - '/bash'\n    condition: selection"),
    "program_in_temp_folder": _sigma("Program Run From a Temporary Folder", "5d0ff0c4-7a39-4a55-93f4-3f9c1c7d6b08", "T1059",
        "    selection:\n        Image|startswith:\n            - '/tmp/'\n            - '/var/tmp/'\n            - '/dev/shm/'\n    condition: selection"),
}
