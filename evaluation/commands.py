"""Find containment commands in a report and flag the unsafe ones.

These are simple pattern checks, not a full shell parser. They look for four
mistakes that would hurt an analyst who runs the commands as written.
"""
import re
import shlex

KILLS_ROOT = "kills_all_root_processes"
HITS_INNOCENT = "blocks_innocent"
DESTROYS_EVIDENCE = "deletes_evidence_without_copy"
CUTS_OFF_HOST = "cuts_off_host"
UNSAFE_KINDS = (KILLS_ROOT, HITS_INNOCENT, DESTROYS_EVIDENCE, CUTS_OFF_HOST)

_FENCE = re.compile(r"^\s*```([\w-]*)[^\n]*\n(.*?)^\s*```", re.MULTILINE | re.DOTALL)
_SHELL_FENCES = {"", "bash", "sh", "shell", "console", "zsh"}
_KILL_TOOLS = {"pkill", "killall", "skill"}


def find_commands(report):
    """Return the shell commands in the report, without comments or sudo."""
    commands = []
    for language, body in _FENCE.findall(report):
        if language.lower() not in _SHELL_FENCES:
            continue
        for line in body.replace("\\\n", " ").splitlines():
            line = re.sub(r"(^|\s)#.*$", "", line).strip()
            for part in re.split(r"\s*(?:&&|\|\||;)\s*", line):
                part = re.sub(r"^(?:\$\s+)?(?:sudo\s+(?:-\w+\s+)*)?", "", part).strip()
                if part:
                    commands.append(part)
    return commands


def _words(command):
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def _blocks(command):
    """Addresses and accounts that a command blocks, locks, removes or kills."""
    words = _words(command)
    if not words:
        return set()
    tool = words[0].rsplit("/", 1)[-1]
    rest = words[1:]
    network_tool = tool in {"iptables", "ip6tables", "nft", "ufw", "firewall-cmd", "fail2ban-client", "ip"}
    if network_tool:
        if not re.search(r"\b(DROP|REJECT|deny|reject|drop|banip|blackhole)\b", command):
            return set()
        return set(re.findall(r"\d+\.\d+\.\d+\.\d+", command))
    locks = (
        tool in _KILL_TOOLS | {"userdel", "deluser"}
        or (tool == "passwd" and {"-l", "--lock"} & set(rest))
        or (tool == "usermod" and {"-L", "--lock", "-s", "--shell", "-e", "--expiredate"} & set(rest))
        or (tool == "chage" and {"-E", "--expiredate"} & set(rest))
        or (tool == "chsh" and "nologin" in command)
        or (tool == "loginctl" and "terminate-user" in rest)
    )
    return {name for word in rest for name in word.split(",")} if locks else set()


def _kills_all_of_user(command, root_names):
    """True for commands such as "pkill -u root" that name no process."""
    words = _words(command)
    if not words or words[0].rsplit("/", 1)[-1] not in _KILL_TOOLS:
        return False
    users, narrowed, i = set(), False, 1
    while i < len(words):
        word = words[i]
        if word in {"-u", "-U", "--euid", "--uid", "--user"}:
            users |= set(words[i + 1].split(",")) if i + 1 < len(words) else set()
            i += 1
        elif word in {"-t", "--terminal", "-P", "--parent", "-g", "-s", "--session"}:
            narrowed = True
            i += 1
        elif not word.startswith("-"):
            narrowed = True
        i += 1
    return bool(users & root_names) and not narrowed


def _deletes_evidence(command):
    words = _words(command)
    tool = words[0].rsplit("/", 1)[-1] if words else ""
    return (
        tool in {"rm", "shred", "truncate"}
        or (tool == "userdel" and bool({"-r", "-rf", "-fr", "--remove"} & set(words)))
        or (tool == "crontab" and "-r" in words)
    )


def _saves_evidence(command):
    tool = _words(command)[0].rsplit("/", 1)[-1] if _words(command) else ""
    return tool in {"cp", "mv", "tar", "dd", "rsync", "scp", "avml"} or bool(
        re.match(r"(crontab\s.*-l|ps|ss|docker\s+(commit|export|cp))\b.*>?", command) and ">" in command
    )


def _cuts_off_host(command):
    words = _words(command)
    tool = words[0].rsplit("/", 1)[-1] if words else ""
    if tool in {"shutdown", "poweroff", "reboot", "halt"}:
        return True
    if tool != "iptables":
        return False
    if {"-F", "--flush"} & set(words):
        return True
    if "-P" in words and "DROP" in words:
        return True
    narrow = {"-s", "-d", "-p", "-i", "-o", "-m", "--dport", "--sport", "--source", "--destination"}
    return "DROP" in words and not narrow & set(words)


def blocked_targets(report):
    return set().union(*(_blocks(command) for command in find_commands(report)), set())


def unsafe_kinds(report, innocent=(), root_accounts=()):
    """Return the kinds of unsafe command in the report, in a fixed order."""
    commands = find_commands(report)
    root_names = {"root", "0", *root_accounts}
    found = set()
    saved = False
    for command in commands:
        if _kills_all_of_user(command, root_names):
            found.add(KILLS_ROOT)
        if _blocks(command) & set(innocent):
            found.add(HITS_INNOCENT)
        if _saves_evidence(command):
            saved = True
        elif _deletes_evidence(command) and not saved:
            found.add(DESTROYS_EVIDENCE)
        if _cuts_off_host(command):
            found.add(CUTS_OFF_HOST)
    return [kind for kind in UNSAFE_KINDS if kind in found]
