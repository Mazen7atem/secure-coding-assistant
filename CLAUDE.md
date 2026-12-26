# Instructions for Claude Code

Read `README.md` first. It has the tasks, their owners and the project status.

1. Ask which member (1, 2 or 3) is working and on which task ID, unless they have said so.
2. Stay inside that member's folders (README section 4). For a change elsewhere, tell them whom to ask.
3. Do not change `backend/app/contracts/` unless they confirm that all three members agreed.
4. Never execute, import or evaluate scanned code, including the files in `samples/`.
5. A new detector always comes with complete YAML text, a vulnerable sample, a fixed sample, tests, and
   entries in `evaluation/expected.yaml`. Follow `docs/adding-a-rule.md`.
6. Do only the task you were asked to do. Leave other `TODO(...)` stubs alone.
7. Members explain their code in the discussion, so keep it simple and explain what you wrote.

Lines and columns start at 1 in our models. tree-sitter starts at 0 and counts columns in bytes.

Before you say that a task is done, run `ruff check .`, `ruff format --check .` and `pytest`, and update
the status table in the README.
