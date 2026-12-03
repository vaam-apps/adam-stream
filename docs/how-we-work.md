# How we work

This repository holds the code and the test vectors of two wire codecs. A wire change here reaches every service that
pins a revision of it, so a change is small, recorded and checked.

**Three places, three questions.**

| Question | The one place that answers it |
|---|---|
| What is the system, and how does it fit together? | The architecture description (arc42) in the private repository skyengpro/another-context |
| Why is it like this, and since when? | The decision records (ADRs) in the same repository: another-backend ADR-0058 (compact stream), ADR-0034 (COSE stream), ADR-0080 (this repository) |
| Who is doing what, and is it done? | The team's board |

Tickets, pull request descriptions, chat threads and code comments are not sources of truth. They point at one of the
three. A ticket that disagrees with an accepted ADR is out of date: fix the ticket.

**Rules for a pull request.**

1. It links its ticket on the board.
2. It does not contradict an accepted ADR. If the change needs a different decision, the same pull request adds an ADR
   that supersedes the old one in another-context, and the reviewer approves the decision along with the code.
3. It never changes a wire value without an ADR: a media type, a header name or value, a CBOR layout, a constant, an error
   kind or a test vector. The wire lands here first. Then each consumer bumps its pinned revision in its own pull request.
4. It runs `just check` before the push. CI runs the same scripts (`tools/ci/`); a new check goes into its script.
5. Its description is the change record: fill `.github/pull_request_template.md`.
6. Commits follow Conventional Commits. release-please turns them into versions and changelogs, one release per crate.
7. Code comments cite ADRs by number and repository, for example `another-backend ADR-0058`.

**AI agents** read the same documents. `AGENTS.md` points here.
