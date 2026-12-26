"""Path traversal (CWE-22). Owner: Member 1.

Reports untrusted data in a file path, unless the code checks that the final path is still
inside the right folder.
"""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding
from app.detectors.python._helpers import WEB_SOURCES, finding_from_flow
from app.engine.taint import RECEIVER, TaintSpec, find_flows

ONE_PATH = (0, "path")
TWO_PATHS = (0, 1, "src", "dst")

SPEC = TaintSpec(
    # Not sys.argv: a command line tool is supposed to open the file that its user names.
    sources=WEB_SOURCES | {"input()"},
    sinks={
        "open": (0, "file"),
        "io.open": (0, "file"),
        "os.open": ONE_PATH,
        "os.remove": ONE_PATH,
        "os.unlink": ONE_PATH,
        "os.rmdir": ONE_PATH,
        "os.mkdir": ONE_PATH,
        "os.makedirs": (0, "name"),
        "os.listdir": ONE_PATH,
        "os.scandir": ONE_PATH,
        "os.rename": TWO_PATHS,
        "os.replace": TWO_PATHS,
        "shutil.copy": TWO_PATHS,
        "shutil.copyfile": TWO_PATHS,
        "shutil.copytree": TWO_PATHS,
        "shutil.move": TWO_PATHS,
        "shutil.rmtree": ONE_PATH,
        "flask.send_file": (0, "path_or_file"),
        "fastapi.responses.FileResponse": ONE_PATH,
        "starlette.responses.FileResponse": ONE_PATH,
        "*.save": (0, "dst"),  # an uploaded file in Flask
        # pathlib: the object itself is the path.
        "*.open": (RECEIVER,),
        "*.read_text": (RECEIVER,),
        "*.read_bytes": (RECEIVER,),
        "*.write_text": (RECEIVER,),
        "*.write_bytes": (RECEIVER,),
        "*.unlink": (RECEIVER,),
        "*.iterdir": (RECEIVER,),
    },
    # basename keeps only the last part. The other two are made for this problem.
    sanitizers=frozenset(
        {
            "os.path.basename",
            "werkzeug.utils.secure_filename",
            "werkzeug.security.safe_join",
            "flask.safe_join",
        }
    ),
    guards=frozenset({"*.is_relative_to", "*.startswith", "*.parents", "os.path.commonpath"}),
    # "/files/../secret" starts with "/files". A check only works after ".." is resolved.
    normalizers=frozenset({"*.resolve", "os.path.realpath", "os.path.abspath", "os.path.normpath"}),
)


class PathTraversalDetector(Detector):
    rule_id = "path-traversal"
    languages = frozenset({Language.PYTHON})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        return [
            finding_from_flow(self.rule_id, source_file, flow)
            for flow in find_flows(source_file, SPEC)
        ]
