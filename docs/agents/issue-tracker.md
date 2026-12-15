# Issue tracker: GitHub

Issues and specs for this repo live as GitHub issues on `dcode/sops-keyring`. Use the `gh` CLI
for all operations.

## In Claude Code cloud sessions

Cloud sessions refuse `gh issue`, `gh pr` and GraphQL; only `gh api` (REST) works. Use these
in place of the porcelain commands below (bodies from a file keep multi-line text intact):

| Operation | REST call |
|---|---|
| Create | `gh api repos/dcode/sops-keyring/issues -f title="..." -F body=@body.md -f 'labels[]=ready-for-agent'` |
| Read | `gh api repos/dcode/sops-keyring/issues/<n> --jq '{number,title,body,state,labels:[.labels[].name]}'` |
| Read comments | `gh api 'repos/dcode/sops-keyring/issues/<n>/comments?per_page=100' --jq '.[].body'` |
| List | `gh api 'repos/dcode/sops-keyring/issues?state=open&labels=<label>&per_page=100'` (drop entries with a `pull_request` key) |
| Comment | `gh api repos/dcode/sops-keyring/issues/<n>/comments -F body=@comment.md` |
| Add label | `gh api repos/dcode/sops-keyring/issues/<n>/labels -f 'labels[]=<label>'` |
| Remove label | `gh api -X DELETE repos/dcode/sops-keyring/issues/<n>/labels/<label>` |
| Close | comment first, then `gh api -X PATCH repos/dcode/sops-keyring/issues/<n> -f state=closed` |

Adding a label that does not exist yet creates it. Sub-issues and blocking use the `gh api`
forms given under **Conventions**. `--paginate` can stop after the first page, so page with
`per_page=100&page=N`.

## Conventions

- **Create an issue**: `gh issue create --title "..." --body "..."`. Use a
  heredoc for multi-line bodies.

- **Read an issue**:
  `gh issue view <number> --json number,title,body,labels,comments`.

- **List issues**:

  ```shell
  gh issue list --state open \
    --json number,title,body,labels,comments \
    --jq '
    [
        .[] | {
            number,
            title,
            body,
            labels: [.labels[].name],
            comments: [.comments[].body]
        }
    ]'
  ```

  with appropriate `--label` and `--state` filters.

- **Make an issue a sub-issue of a parent**:
  `gh issue create --parent <parent> ...`, or
  `gh issue edit <parent> --add-sub-issue <child>` afterwards (`gh` 2.94+). Older `gh`:
  `gh api --method POST repos/dcode/sops-keyring/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>`
  (database id, as in **Blocking** below). Without sub-issues, put `Part of #<parent>` at the top
  of the child body.

- **Blocking**: GitHub's **native issue dependencies**, the canonical, UI-visible representation.
  Add an edge with `gh issue create --blocked-by <n>,<n> ...` or
  `gh issue edit <child> --add-blocked-by <blocker>` (`gh` 2.94+). Older `gh`:
  `gh api --method POST repos/dcode/sops-keyring/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`,
  where `<blocker-db-id>` is the blocker's numeric **database id**
  (`gh api repos/dcode/sops-keyring/issues/<n> --jq .id`, _not_ the `#number` or `node_id`).
  Where dependencies aren't available, fall back to a `Blocked by: #<n>, #<n>` line at the top of
  the child body. A ticket is unblocked when every blocker is closed.

- **Count open blockers**:
  `gh api repos/dcode/sops-keyring/issues/<n> --jq .issue_dependencies_summary.blocked_by`
  (open blockers only; 0 means startable). `gh issue view <n> --json blockedBy`
  also lists closed blockers, so filter it:
  `--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`.

- **Comment on an issue**: `gh issue comment <number> --body "..."`

- **Apply / remove labels**: `gh issue edit <number> --add-label "..."` /
  `--remove-label "..."`

- **Close**: post the explanation with `gh issue comment <number> --body "..."`,
  then `gh issue close <number>`. On an already-closed issue,
  `gh issue close --comment` drops the comment and still exits 0.

Infer the repo from `git remote -v`; `gh` does this automatically when run
inside a clone.

File issues only into the user's own repo unless the user says otherwise. In
a fork, `gh` can default to the upstream parent, so before the first `gh issue create`
of a session, check the target with `gh repo view --json nameWithOwner` and
confirm it with the user if it is not their repo.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/) (`<type>(<optional scope>):
<description>`, such as `feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`).

Reference the associated GitHub issue in a commit footer (trailer) so GitHub links the commit and
drives issue closing on merge:

- Resolving an issue: `Fixes: #<number>` (or `Closes: #<number>`, `Resolves: #<number>`), which
  auto-closes the issue when merged into the default branch.
- Partial progress: `Refs: #<number>` (links the commit without auto-closing the issue).

```text
feat(auth): refresh expired session tokens

Fixes: #42
```

## Pull requests as a triage surface

**PRs as a request surface: no.** _(Set to `yes` if this repo treats external
PRs as feature requests; the `triage` skill reads this flag.)_

When set to `yes`, PRs run through the same labels and states as issues, using the `gh pr`
equivalents:

- **Read a PR**: `gh pr view <number>`, then `gh pr view <number> --comments`
  (off a TTY, `--comments` prints only the comments, not the body), and
  `gh pr diff <number>` for the diff.

- **List external PRs for triage**:

  ```shell
  gh api --paginate 'repos/dcode/sops-keyring/pulls?state=open' \
    --jq '
        .[] | select(.author_association |
        IN("OWNER","MEMBER","COLLABORATOR") | not) |
        {
            number,
            title,
            author: .user.login,
            author_association,
            labels: [.labels[].name]
        }
    '
  ```

- **Comment / label / close**: `gh pr comment`,
  `gh pr edit --add-label`/`--remove-label`, `gh pr close`.

GitHub shares one number space across issues and PRs, so a bare `#42` may be
either: resolve with `gh pr view 42` and fall back to `gh issue view 42`.

## When a skill says "publish to the issue tracker"

Create a GitHub issue.

## When a skill says "fetch the relevant ticket"

Read it as in **Read an issue** above.

## Wayfinding operations

Used by the `wayfinder` skill. The **map** is a single issue with **child** issues as
tickets.

- **Map**: a single issue labeled `wayfinder:map`, holding the Notes /
  Decisions-so-far / Fog body. `gh issue create --label wayfinder:map`.
- **Child ticket**: an issue linked to the map as a GitHub sub-issue (see
  **Make an issue a sub-issue of a parent**). Where sub-issues aren't
  enabled, add the child to a task list in the map body and put `Part of #<map>`
  at the top of the child body. Labels: `wayfinder:<type>`
  (`research`/`prototype`/`grilling`/`task`).
  Once claimed, the ticket is assigned to the driving dev.
- **Blocking**: see **Blocking** under Conventions.
- **Frontier query**: list the map's open children
  (`gh issue list --state open`, scoped to the map's sub-issues / task
  list), drop any with an open blocker (see **Count open blockers**, or
  an open issue in the `Blocked by` line) or an assignee; first in map
  order wins.
- **Claim**: `gh issue edit <n> --add-assignee @me`, the session's
  first write, then `gh issue comment <n> --body "Claimed by agent session <client>:<id>"`
  where `<id>` is whatever the client's resume command accepts (e.g.
  `goose session --resume`, `claude --resume`), so a later session can resume it.
- **Resolve**: `gh issue comment <n> --body "<answer>"`, then
  `gh issue close <n>`, then append a context pointer (gist + link) to
  the map's Decisions-so-far.
