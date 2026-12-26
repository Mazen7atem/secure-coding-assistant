# Contributing

## Branches and pull requests

- Nobody pushes directly to `main`. All changes arrive through a pull request.
- Name branches `m<member number>/<topic>`, such as `m1/taint-tracking`. Use `all/<topic>` for shared
  work.
- A pull request can be merged when CI is green. There is no review for each pull request. Instead, all
  three members review the whole project together before delivery.
- Keep pull requests small: one task, or one part of a task.
- Write `Closes #<issue number>` in the description, so that merging closes the issue.

This is a team agreement until branch protection for `main` is turned on in the repository settings.

## Folders and contracts

- Work in the folders you own (see the [team table](README.md#4-team)). If you need a change in
  another member's folder, ask them or open an issue.
- **Changes to `backend/app/contracts/` need the agreement of all three members.** Write the reason in
  the pull request, and update `docs/api.md` and `fixtures/` in the same pull request.

## Commit messages

Start with the task ID, then say what the commit does, as a command and in at most 72 characters:

```
M1-4: Track taint through string formatting
M2-2: Refuse zip entries that leave the target folder
```

## Before you push

```bash
ruff check .
ruff format .
pytest
```

## Security rules

- Never execute, import or evaluate scanned code, including our own samples.
- Never commit real passwords, keys or tokens. Fake ones must be obviously fake and must not look like
  a real key format.
- Treat scanned code as untrusted everywhere: escape it in reports, and insert it with `textContent`
  on the page.
