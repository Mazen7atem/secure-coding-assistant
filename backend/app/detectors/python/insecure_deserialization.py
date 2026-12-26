"""Insecure deserialization (CWE-502). Owner: Member 1.

Functions such as `pickle.loads` can run code while they read the data. So every use with
data that is not a fixed value is reported, and the data flow only decides how certain we are.
"""

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding
from app.detectors.python._helpers import (
    LOCAL_SOURCES,
    WEB_SOURCES,
    called_function,
    finding_from_flow,
    get_argument,
)
from app.engine.names import import_aliases
from app.engine.nodes import make_finding, node_text, walk
from app.engine.taint import TaintSpec, find_flows

# The dangerous function, and the keyword of its data. The data is always the first argument.
UNSAFE_FUNCTIONS = {
    "pickle.loads": "data",
    "pickle.load": "file",
    "pickle.Unpickler": "file",
    "_pickle.loads": "data",
    "_pickle.load": "file",
    "cPickle.loads": "data",
    "cPickle.load": "file",
    "dill.loads": "str",
    "dill.load": "file",
    "cloudpickle.loads": "data",
    "cloudpickle.load": "file",
    "joblib.load": "filename",
    "pandas.read_pickle": "filepath_or_buffer",
    "marshal.loads": "bytes",
    "marshal.load": "file",
    "jsonpickle.decode": "string",
    "yaml.load": "stream",
    "yaml.load_all": "stream",
    "yaml.unsafe_load": "stream",
    "yaml.unsafe_load_all": "stream",
}
SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})

SPEC = TaintSpec(
    sources=WEB_SOURCES | LOCAL_SOURCES,
    sinks={name: (0, keyword) for name, keyword in UNSAFE_FUNCTIONS.items()},
    parameters_are_sources=True,
)


def _has_safe_loader(call: Node, function: str) -> bool:
    if function not in {"yaml.load", "yaml.load_all"}:
        return False
    loader = get_argument(call, 1, "Loader")
    return node_text(loader).rpartition(".")[2] in SAFE_YAML_LOADERS


def _is_fixed_value(node: Node) -> bool:
    return node.type == "string" and all(part.type != "interpolation" for part in node.children)


class InsecureDeserializationDetector(Detector):
    rule_id = "insecure-deserialization"
    languages = frozenset({Language.PYTHON})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        root = source_file.tree.root_node
        aliases = import_aliases(root, source_file.language)
        flows = {flow.sink.id: flow for flow in find_flows(source_file, SPEC)}
        findings = []
        for node in walk(root):
            if node.type != "call":
                continue
            function = called_function(node, aliases)
            if function not in UNSAFE_FUNCTIONS or _has_safe_loader(node, function):
                continue
            if node.id in flows:
                findings.append(finding_from_flow(self.rule_id, source_file, flows[node.id]))
                continue
            data = get_argument(node, 0, UNSAFE_FUNCTIONS[function])
            if data is not None and not _is_fixed_value(data):
                findings.append(
                    make_finding(
                        rule_id=self.rule_id,
                        source_file=source_file,
                        node=node,
                        confidence=Confidence.LOW,
                    )
                )
        return findings
