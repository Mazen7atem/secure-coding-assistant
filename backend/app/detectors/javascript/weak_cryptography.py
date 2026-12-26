"""Weak cryptography (CWE-327). Owner: Member 2."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding
from app.detectors.javascript._helpers import (
    call_arguments,
    call_name,
    make_finding,
    string_literal_value,
    walk,
)

WEAK_HASH_ALGORITHMS = frozenset({"md4", "md5", "sha1", "sha-1", "ripemd160"})
WEAK_CIPHER_PREFIXES = ("des", "rc2", "rc4", "bf", "blowfish")


def _is_weak_cipher(algorithm: str) -> bool:
    algo = algorithm.strip().lower()
    return algo.endswith("-ecb") or algo.startswith(WEAK_CIPHER_PREFIXES)


class WeakCryptographyDetector(Detector):
    rule_id = "weak-cryptography"
    languages = frozenset({Language.JAVASCRIPT})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        root = source_file.tree.root_node
        findings: list[RawFinding] = []

        for node in walk(root):
            if node.type != "call_expression":
                continue

            callee = call_name(node)
            args = call_arguments(node)
            if not args:
                continue

            is_weak = False

            if callee == "createHash" or callee.endswith(".createHash"):
                algo = string_literal_value(args[0])
                is_weak = algo is not None and algo.strip().lower() in WEAK_HASH_ALGORITHMS
            elif callee == "createHmac" or callee.endswith(".createHmac"):
                algo = string_literal_value(args[0])
                is_weak = algo is not None and algo.strip().lower() in WEAK_HASH_ALGORITHMS
            elif callee == "createCipher" or callee.endswith(".createCipher"):
                # crypto.createCipher is deprecated and derives keys without a salt/IV.
                is_weak = True
            elif callee == "createCipheriv" or callee.endswith(".createCipheriv"):
                algo = string_literal_value(args[0])
                is_weak = algo is not None and _is_weak_cipher(algo)
            elif callee.endswith("subtle.digest"):
                algo = string_literal_value(args[0])
                is_weak = algo is not None and algo.strip().lower() in WEAK_HASH_ALGORITHMS

            if is_weak:
                findings.append(
                    make_finding(
                        rule_id=self.rule_id,
                        source_file=source_file,
                        node=node,
                        confidence=Confidence.HIGH,
                    )
                )

        return findings
