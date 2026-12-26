"""OS command injection (CWE-78). Owner: Member 1.

Reports untrusted data in a command that a shell reads. Without a shell, as in
`subprocess.run(["ping", host])`, characters such as `;` have no special meaning.
"""

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding
from app.detectors.python._helpers import (
    LOCAL_SOURCES,
    WEB_SOURCES,
    called_function,
    finding_from_flow,
    get_argument,
    is_plain_wrapper,
)
from app.engine.names import import_aliases
from app.engine.nodes import node_text
from app.engine.taint import TaintSpec, find_flows

# These always use a shell.
SHELL_FUNCTIONS = {
    "os.system": (0, "command"),
    "os.popen": (0, "cmd"),
    "subprocess.getoutput": (0, "cmd"),
    "subprocess.getstatusoutput": (0, "cmd"),
    "asyncio.create_subprocess_shell": (0, "cmd"),
    "*.exec_command": (0, "command"),  # paramiko: runs on another computer
}
# These use a shell only with `shell=True`.
SUBPROCESS_FUNCTIONS = {
    f"subprocess.{name}": (0, "args")
    for name in ("run", "call", "check_call", "check_output", "Popen")
}
SHELL_PROGRAMS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell"})

SPEC = TaintSpec(
    sources=WEB_SOURCES | LOCAL_SOURCES,
    sinks=SHELL_FUNCTIONS | SUBPROCESS_FUNCTIONS,
    sanitizers=frozenset({"shlex.quote", "shlex.join", "pipes.quote"}),
    parameters_are_sources=True,
)


def _uses_shell(call: Node) -> bool:
    shell = get_argument(call, None, "shell")
    if shell is not None and node_text(shell) not in {"False", "None", "0"}:
        return True
    # `subprocess.run(["sh", "-c", command])` also starts a shell.
    command = get_argument(call, 0, "args")
    if command is None or command.type not in {"list", "tuple"} or command.named_child_count < 3:
        return False
    program, option = (node_text(part).strip("\"'") for part in command.named_children[:2])
    return program.rpartition("/")[2] in SHELL_PROGRAMS and option.lower() in {"-c", "/c"}


class OsCommandInjectionDetector(Detector):
    rule_id = "os-command-injection"
    languages = frozenset({Language.PYTHON})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        aliases = import_aliases(source_file.tree.root_node, source_file.language)
        findings = []
        for flow in find_flows(source_file, SPEC):
            needs_shell = called_function(flow.sink, aliases) in SUBPROCESS_FUNCTIONS
            if is_plain_wrapper(flow) or (needs_shell and not _uses_shell(flow.sink)):
                continue
            findings.append(finding_from_flow(self.rule_id, source_file, flow))
        return findings
