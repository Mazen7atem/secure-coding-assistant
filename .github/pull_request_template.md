## What and why

<!-- One or two sentences. -->

Task: M?-?
Closes #

## Checklist

- [ ] `ruff check .`, `ruff format --check .` and `pytest` pass
- [ ] I changed only my own folders, or the owner agreed
- [ ] `contracts/` is unchanged, or all three members agreed
- [ ] The README status is up to date

For a detector:

- [ ] The vulnerable sample is detected at the right line
- [ ] The fixed sample gives no finding for this rule
- [ ] The YAML text is complete, with no TODO left
- [ ] Both samples are in `evaluation/expected.yaml`
- [ ] Known false positives are written in `docs/report/08-limitations.md`
