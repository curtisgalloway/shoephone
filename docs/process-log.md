<!--
  SPDX-FileCopyrightText: 2026 Curtis Galloway
  SPDX-License-Identifier: Apache-2.0
-->

# Process log

Where the agent's own process cost time. Findings about the project go in the
plan's backlog, not here.

## 2026-12-14T14:43-08:00 — The plan skipped the design-phase notebook chapter

- Chapter: M1.
- What happened: the plan was written without a `design` notebook chapter,
  which the project-plan skill asks for from the first design session. The
  plan records that the design's "Decisions made" table stands in for it.
- Cost: none measured; the design-phase dead ends (an HTTPS option withdrawn,
  a concurrency answer that reversed the recommendation) live only in the
  pull request text.
- Would have prevented it: reading the lab-notebook skill before writing the
  design, as project-plan says.
- Fix belongs in: the agent's adherence to the `project-plan` skill.

## 2026-12-14T14:56-08:00 — A brief that fixed the admission rules left the hand-out order open

- Chapter: M1.
- What happened: the implementer's brief specified which requests are admitted
  but not the order in which `poll` hands jobs to a runner. The implementer
  picked queued-first; the review found it unsafe; the fix then broke eight
  tests built on the first order.
- Cost: one extra implementer round and a recheck.
- Would have prevented it: reading how the runner consumes `poll` before
  writing the brief. The orchestrator had a research report saying the runner
  acts on a single pending job and did not carry that into the brief.
- Fix belongs in: the `delegate-implementation` skill (a brief for a change
  to a producer should name its consumers' assumptions).

## 2026-12-14T14:56-08:00 — A zsh glob aborted a search command

- Chapter: M1 (during the audits that led to it).
- What happened: an `ls` with unquoted `*` patterns aborted with "no matches
  found" before any path was listed, and the search was redone with `find`.
- Cost: one wasted command.
- Would have prevented it: the source-tree rule on quoting globs already says
  this; it was not followed.
- Fix belongs in: the agent's adherence to the existing instruction.

## 2026-12-14T17:40-08:00 — The planned review could not run in the session that did the milestone

- Chapter: M2.
- What happened: the plan names `review-swarm` for every milestone close.
  The milestone was run by a session that cannot start subagents, so the
  seven reviewers the planner chose could not be launched. The session fell
  back to a self-review and recorded it as one.
- Cost: the milestone closed on a weaker review than planned, and an
  optional follow-up (plan backlog B12) to run the independent one.
- Would have prevented it: the orchestrating session running the review
  itself on the implementer's branch before the checkpoint commit, or the
  plan naming a fallback for sessions that cannot delegate.
- Fix belongs in: the `orchestrate-milestones` skill (say which session runs
  a review that needs subagents).

## 2026-12-14T18:06-08:00 — The notebook chapter was opened at the end, not the start

- Chapter: M3.
- What happened: the session read the lab-notebook skill at the start and
  then wrote the whole M3 chapter after the second commit. Every entry
  carries one time.
- Cost: the times between events are lost. One entry, written from memory,
  first said a test gap was found by a failing check when it had been found
  by reading the tests before any check ran; it was caught on re-reading
  and corrected before the commit.
- Would have prevented it: writing the opening entry before the first edit,
  and each decision entry when the decision was made.
- Fix belongs in: the agent's adherence to the `lab-notebook` skill. The
  same thing happened in M2.

## 2026-12-14T18:06-08:00 — A temporary change that proved nothing

- Chapter: M3.
- What happened: one of the temporary code changes used to check that the
  tests can fail was written so that it changed no behavior, and all tests
  passed. It read at first like a gap in the tests.
- Cost: one extra build and test run.
- Would have prevented it: stating, before running a temporary change, the
  input for which the changed code gives a different answer.
- Fix belongs in: the agent's own practice; no skill covers it.

## 2026-12-14T18:06-08:00 — Two tests failed on assumptions about the test host

- Chapter: M3.
- What happened: a test that lists the command's open descriptors assumed
  the listing program opens one descriptor of its own (it opens two here),
  and a test that starts six recipes at once ran into an existing race in
  creating log directories.
- Cost: one extra test run. The second is a real finding and went to the
  plan's backlog (B13).
- Would have prevented it: nothing cheap; this is what a first run is for.
- Fix belongs in: nowhere.

## 2026-12-14T18:17-08:00 — A claim about descriptor handling was written down without a test

- Chapter: M3.
- What happened: the first version of `hold_result_fd` was described, in a
  code comment and in the notebook, as taking descriptor 3. It never did
  when 3 was free. The end-to-end tests passed anyway, because the log file
  happened to sit on 3. The independent review found it by reading (F1).
- Cost: one medium review finding and a fix round. The seven temporary
  changes run before the review did not include this function.
- Would have prevented it: a test for the function's stated effect before
  writing the claim, and choosing what to break from the list of
  non-obvious mechanisms, not only from the acceptance criteria.
- Fix belongs in: the `project-plan` skill, where it says to check that
  tests can fail (name each mechanism the notebook marks as a surprise).

## 2026-12-14T18:17-08:00 — The orchestrator ran the review the implementer could not

- Chapter: M3.
- What happened: the M2 entry above asked for the orchestrating session to
  run a review that needs subagents. For M3 it did: the implementer stopped
  at the gate, the orchestrator ran the full tier and sent decisions back.
- Cost: none beyond the review itself; it found two medium issues a
  self-review had every chance to miss.
- Would have prevented it: not applicable; this records that the change
  worked.
- Fix belongs in: the `orchestrate-milestones` skill, as the M2 entry said.

## 2026-12-14T18:33-08:00 — A test passed on the build machine and failed in CI on inherited descriptors

- Chapter: M3.
- What happened: a test listed the command's open descriptors and passed
  locally, where the test process happened to hold no inheritable one. On
  the CI runner the process held two, and the test failed after the
  milestone's checkpoint and its review.
- Cost: a red pull request, one more fix round, and a property claimed in
  the evidence file ("nothing else is inherited") that the code did not
  enforce.
- Would have prevented it: making the test create the condition it guards
  against (an inheritable descriptor in the parent) instead of relying on
  the host not to have one. The first run of that test had already shown
  host differences (the listing program's own descriptors), which was the
  moment to ask what else differs.
- Fix belongs in: the agent's own practice, and the `project-plan` skill's
  verification step (a test of "nothing leaks" must plant the leak).

## 2026-12-14T18:39-08:00 — A check that tests can fail was read before its log

- Chapter: M4a.
- What happened: the script that ran fifteen temporary code changes printed
  only the names of the failing tests. For two changes the only names were
  executor tests with no path to the changed code, and for four more only a
  unit test, because `cargo test` stops at the first failing binary and the
  HTTP-level tests never ran. Both were nearly recorded as coverage.
- Cost: one more run of six changes, and about ten minutes measuring the
  unrelated failures (which turned out to be a real finding, backlog B18).
- Would have prevented it: running such a script with `--no-fail-fast`, and
  having it print each failing assertion beside the test's name.
- Fix belongs in: the agent's own practice; the M3 entry about temporary
  changes that prove nothing is the same lesson from the other side.

## 2026-12-14T18:43-08:00 — The split into M4a and M4b was decided before the session

- Chapter: M4a.
- What happened: the orchestrating session chose the plan's safe split
  before launching the implementer and wrote the divided criteria and
  rollout tests into the brief. The implementing session opened the
  notebook before its first edit this time and wrote each entry when the
  thing happened.
- Cost: none; this records that both changes worked. The daemon half alone
  came to about 3,000 changed lines.
- Would have prevented it: not applicable.
- Fix belongs in: nowhere.

## 2026-12-14T18:58-08:00 — A review decision met a fact the decider did not have

- Chapter: M4a.
- What happened: the decision on one finding said to refuse any recipe
  failure that carries `addresses`. The runner built in M2 uses that field
  to name the parameter that did not fit. The implementing session kept
  parameter names on a refusal, wrote down why, and flagged it, instead of
  either following the wording or asking and waiting.
- Cost: none yet; a recheck that disagrees would cost one more round.
- Would have prevented it: the implementer's first report listing, for
  each wire field, who already writes it and what they put there.
- Fix belongs in: the `orchestrate-milestones` skill's report format (name
  the existing writers of any field a milestone starts to check).

## 2026-12-14T19:11-08:00 — The operating system had already written down the cause

- Chapter: M4b.
- What happened: a test failure that came and went (backlog B18) had been
  measured twice and guessed at once. The guess was wrong. The cause was in
  the system's own crash reports the whole time, 26 of them, each with the
  stack that named it. They were opened only after about ten minutes of
  reasoning about who could have sent a signal.
- Cost: about ten minutes, and one wrong cause recorded in the backlog by
  the session before.
- Would have prevented it: when a child process dies by a signal nobody
  sent, look for the system's crash report before reasoning about it.
- Fix belongs in: the agent's own practice; worth a line in the project's
  notes on debugging the executor tests on macOS.

## 2026-12-14T19:29-08:00 — Temporary changes found a missing test, again

- Chapter: M4b.
- What happened: of 28 temporary code changes, one made no test fail: the
  journal entry that says a command has started. The script ran with
  `--no-fail-fast` and printed each failing test's name this time, as the
  M4a entry asked, so the result could be read at once.
- Cost: none; one test was added.
- Would have prevented it: not applicable; this is the practice working.
- Fix belongs in: nowhere.

## 2026-12-14T19:30-08:00 — A review arrived in the middle, and fit

- Chapter: M4b.
- What happened: the orchestrating session ran a security review on one
  commit while the implementing session was still working, and sent one
  finding with its decision already made (what to change, what not to
  change, what to record). It was applied in one commit.
- Cost: about five minutes.
- Would have prevented it: not applicable. The finding was about what a
  design leaves unsigned, which the implementing session had built without
  remark.
- Fix belongs in: the `project-plan` skill's design checklist could ask,
  for anything shown beside a signature, which shown fields the signer's
  device can check itself.

## 2026-12-14T19:42-08:00 — A copied function brought its gap along

- Chapter: M4b.
- What happened: the recipe orphan path was written by copying Terraform's
  and changing the result names. The review found a gap in the copy that
  the original has too: a claim journaled, its answer lost, and no state
  left to look at the job again. Nobody had found it in the original.
- Cost: one review finding (medium) and about ten minutes to fix; the
  original stays as a backlog item.
- Would have prevented it: when copying a function that handles a lost
  reply, walk each of its error returns and ask what will look at this
  again, before changing anything else.
- Fix belongs in: the agent's own practice; the review's correctness arm
  already asks it.

## 2026-12-14T19:55-08:00 — The plan called a file a copy, and it is not

- Chapter: M6.
- What happened: the plan's M6 scope lists "the `skills/shoephone/SKILL.md`
  copy". The file is a separate document with a different purpose, and
  nothing in the repository keeps the two in step. The brief had asked for
  this to be checked before copying anything, so no time was lost.
- Cost: about two minutes, to `diff` the two and search for anything that
  names the path.
- Would have prevented it: the plan naming what each file is for, not only
  its path, when a milestone's scope lists a document.
- Fix belongs in: the `project-plan` skill's milestone template could ask,
  for each document in scope, whether it is written by hand or produced
  from another file.

## 2026-12-14T20:08-08:00 — A filtered test run reported a survivor that was not one

- Chapter: M6.
- What happened: to save time, the temporary-change run chose tests by a
  list of name fragments. One test's name matched none of them, so the
  change it guards against looked as if it had survived.
- Cost: one extra run, about three minutes.
- Would have prevented it: running the whole test file for each temporary
  change (six seconds here), or checking first that the filter selects
  every new test.
- Fix belongs in: the agent's own practice. A survivor is checked against
  the list of tests that ran before it is believed.

## 2026-12-14T20:15-08:00 — A promise was tested where it was written, not where input arrives

- Chapter: M6.
- What happened: the milestone promised that a parameter value is never
  printed, and tested it by passing a marked value through every run. The
  review found the value echoed for `--param=name=value`, a spelling no
  test used, by a line of the flag parser that predates the milestone and
  that the new code never looked at.
- Cost: one medium review finding and about five minutes to fix.
- Would have prevented it: for a "never printed" promise, start from every
  place the program prints an argument it was given, not from the new
  function that handles the argument; and try each spelling of a new flag.
- Fix belongs in: the agent's own practice; the review's correctness arm
  caught it, as it should.

## 2026-12-14T20:06-08:00 — A notebook timestamp was guessed

- Chapter: M5.
- What happened: two notebook entries were stamped a few minutes ahead of
  the clock, because the time was estimated from the previous entry
  instead of read. The next reading of the clock showed it; a correction
  entry was appended.
- Cost: one correction entry.
- Would have prevented it: reading the clock in the same command that
  appends the entry.
- Fix belongs in: the `lab-notebook` skill could give the append as one
  command that takes the timestamp from `date`.

## 2026-12-14T20:21-08:00 — An edit script stopped halfway, twice

- Chapter: M5.
- What happened: source edits were made with small scripts that assert each
  replaced text occurs once. Twice a later assertion failed after an
  earlier file in the same script had been written, so the script had to
  be split and its second half run again.
- Cost: about three minutes and one confusing compile.
- Would have prevented it: checking every assertion of a script before
  writing any file, or one file per script.
- Fix belongs in: the agent's own practice.

## 2026-12-14T20:21-08:00 — New tests that all passed the first time

- Chapter: M5.
- What happened: ten end-to-end refusal tests passed on their first run,
  and every refusal reports the same category, so nothing showed that each
  test was refusing for the reason in its name. Removing each check in turn
  settled it, found two missing tests, and showed one test passing for a
  neighboring reason.
- Cost: about ten minutes of machine time, run beside the writing.
- Would have prevented it: not applicable; this is the practice working.
  It was cheap because the script from the earlier milestones' entries
  prints each failing test's name.
- Fix belongs in: nowhere.

## 2026-12-14T20:21-08:00 — Two sessions edit the same long table rows

- Chapter: M5.
- What happened: `AGENTS.md` keeps each decision as one very long table
  row, and the M6 session edits the "Recipe jobs" row in parallel. To keep
  the merge possible this session added a new row that says it supersedes
  one sentence of that row, which leaves the file saying two things until
  someone folds them.
- Cost: a wart in `AGENTS.md` for the orchestrating session to tidy.
- Would have prevented it: a brief that names which session owns which row
  when two run in parallel, or decisions kept as short sections instead of
  one-line table cells.
- Fix belongs in: the `orchestrate-milestones` skill (parallel briefs
  should assign shared files by section), and the project's `AGENTS.md`
  layout.

## 2026-12-14T20:45-08:00 — A limitation written where reviewers read, not where the claim was made

- Chapter: M5.
- What happened: the implementing session recorded what the runner's check
  does not prove in the evidence file, the plan's backlog and the notebook,
  and left the unqualified claim standing in the code's module comment,
  `AGENTS.md` and `RUNNER.md`. The security review rated the gap between
  the two high.
- Cost: one high finding and three documents to correct after review.
- Would have prevented it: on recording a limitation, search the tree for
  the sentence it limits and qualify each place before the review.
- Fix belongs in: the `project-plan` skill's close-out step (when a
  limitation is added, grep for the claim it contradicts).

## 2026-12-14T20:45-08:00 — A test hook that stated the result instead of moving the clock

- Chapter: M5.
- What happened: the first hook for "the wall clock went backwards" set a
  flag after the real clock had been read, so the code that reads the
  clock was not under test. Removing that code's handling failed nothing.
  The temporary change found it within minutes.
- Cost: one rewrite of the hook and one more round of temporary changes.
- Would have prevented it: an injected clock replaces what the clock
  returns, never what the caller concludes from it.
- Fix belongs in: the agent's own practice.

## 2026-12-14T20:45-08:00 — A banned word in a commit subject, caught before the commit

- Chapter: M5.
- What happened: the first draft of a commit subject used a word the
  user's instructions rule out. It was caught on re-reading the message
  file, before `git commit`.
- Cost: none.
- Would have prevented it: the grep for those words, already run over the
  diff, run over the message file too.
- Fix belongs in: the agent's own practice.

## 2026-12-14T21:11-08:00 — A commit gated on a pipeline that ends in a filter

- Chapter: M7.
- What happened: the command that made the second M7 commit ran
  `cargo clippy ... | tail -3 && git commit`. The exit status of that
  pipeline is `tail`'s, so the commit was made although `clippy` had
  failed on an unused test helper. The repository's instructions name this
  exact mistake. The next commit restored a clean `clippy` and says so in
  its message.
- Cost: one commit on the branch that does not pass the project checks.
- Would have prevented it: running each check as its own command and
  reading its exit status, which every later check in the session did.
- Fix belongs in: the agent's own practice; a pre-commit hook that runs
  the four checks would make it mechanical.

## 2026-12-14T21:11-08:00 — A test that asserted more than the design can give

- Chapter: M7.
- What happened: the first version of the kind-mismatch test asserted the
  job ended at the daemon. It cannot, when the daemon itself knows the
  job's true kind and is handed a result of another kind. What B8 asks is
  that the loop is not held. The test now shows that, and the case with
  nobody lying, in which the result is taken.
- Cost: one rewrite of one test.
- Would have prevented it: writing down, before the test, which party
  decides each outcome the test asserts.
- Fix belongs in: the agent's own practice.

## 2026-12-14T21:20-08:00 — A running job acted on again, found by a check and not by the author

- Chapter: M7.
- What happened: the loop rewrite kept submitted jobs by id and never
  asked whether an id in a poll's answer belonged to a job already
  running. An automated security check of the commit found it. The
  shared-state table written afterward has a row for a job's directories;
  writing that table before the code would have asked "who else can touch
  this directory" at the right time.
- Cost: one fix commit and one test, during the build and not after the
  review.
- Would have prevented it: the shared-state table first, with one row per
  directory and every function that writes it.
- Fix belongs in: the `project-plan` skill's guidance for a milestone
  whose review focus is shared state (draft the table before the code).

## 2026-12-22T17:50-08:00 — A week's interruption between a milestone's build and its review

- Chapter: M7.
- What happened: a usage limit stopped the session on 2026-12-15, after
  the implementation was committed and while the closing review was
  running. It resumed on 2026-12-22. In that week the base branch moved
  (one merge of an earlier milestone and one unrelated change), so the
  branch had to be rebased, with one conflict; the review's first run
  lost five of fourteen reviewers and had to be run again in full; and
  the scratch space was cleared.
- Cost: a second full review run; a rebase and its checks; a week between
  writing the code and fixing what the review found in it.
- Would have prevented it: nothing in this session's control. The files
  in the repository (evidence, notebook, plan) were enough to resume from,
  which is what they are for.
- Fix belongs in: the `orchestrate-milestones` skill (when a run is close
  to a limit, do not start a review that cannot finish).

## 2026-12-22T17:50-08:00 — Run logs kept only in the scratch space were lost

- Chapter: M7.
- What happened: the evidence file reported six full runs, 30 repeat runs
  and eight temporary changes from logs that lived only in a private run
  directory, which was cleared during the interruption. The counts were
  already written down; the logs behind them cannot be shown. The same
  goes for the first review run's result files. The runs made after the
  review were made again from scratch and their logs are, once more, only
  in a private run directory.
- Cost: none to the result; the evidence for the first part of the
  session is now its own record and no more.
- Would have prevented it: nothing cheap. Run logs do not belong in a
  public repository, and the scratch space is not durable.
- Fix belongs in: the `project-plan` skill's note on evidence (quote the
  line that matters into the evidence file at the time, as was done, and
  say plainly that the log itself is not kept).

## 2026-12-22T17:50-08:00 — Assertions kept passing, not kept testing

- Chapter: M7.
- What happened: when a job's nonce record began to be removed at the
  job's end, four inherited assertions that read it afterward were changed
  to assert that it was gone, with messages that still claimed the old
  thing ("never spent", "no nonce was drawn"). They passed whatever the
  code did. The review found them; the builder's own list of changed tests
  had described the change without noticing what it gave up.
- Cost: two findings, four assertions rewritten, three temporary changes
  to show they bite again.
- Would have prevented it: for every assertion changed to keep an old test
  passing, name the temporary change that would make the new assertion
  fail, and try it.
- Fix belongs in: the agent's own practice; it is the same rule the
  temporary changes already follow for new tests.

## 2026-12-22T18:09-08:00 — A review fix that reached further than the finding

- Chapter: M7.
- What happened: review finding S-F4 asked that a journal the orphan path
  writes under `projects/` be recovered at startup, "for each recipe name
  (or for every directory there, if that is simpler and safe)". The fix
  took every directory, and so also took a real project that is out of
  the configuration, closing its journal without that project's own
  recovery. The notebook entry for the decision gave "only the journal is
  touched" as the reason it was safe. The recheck found it (N1). This was
  on the path rollout rule 5 exists to protect.
- Cost: one recheck finding, one more fix, three more tests, and a row of
  the Terraform-path table rewritten.
- Would have prevented it: for a fix that adds a statement to the
  Terraform path, list what else can be in the place it reads, and say
  for each why acting on it is right, before choosing the wider of two
  offered scopes.
- Fix belongs in: the agent's own practice; and the plan's rollout rule 5
  could say that a review fix on that path gets the same statement-by-
  statement account as the milestone's own changes.

## 2026-12-22T18:46-08:00 — A weakness written down where it should have been fixed

- Chapter: M8.
- What happened: the first build kept a git mirror per recipe that the
  review user could write. The builder saw that anything running as that
  user could then steer a later fetch, wrote it into the module as "not
  protected", and planned a backlog item. The brief's review focus was
  exactly "what a hostile repository can make the fetch or export do". A
  security check run by the orchestrating session on that commit raised
  it, and two more of the same kind (the tree given to the recipe's user;
  a hand-over that walked a tree by path), and all had to be fixed before
  the report.
- Cost: `source.rs` rewritten once, its twenty tests reworked, the layout
  of a job directory changed, one more commit.
- Would have prevented it: when the builder's own note says "not
  protected" about something the brief names as the review focus, stop
  and either fix it or ask, before building tests and documents on it.
  The cheaper design (no mirror) was available from the start and was
  passed over because the brief had said "one mirror per recipe".
- Fix belongs in: the agent's own practice; and a brief that fixes a
  mechanism ("one mirror") could say which property the mechanism is for,
  so that a builder who finds the two in conflict knows which wins.

## 2026-12-22T18:52-08:00 — A temporary change that seemed to survive, again

- Chapter: M8.
- What happened: one of seventeen temporary changes was reported as not
  caught. The test run's name filter matched no test, so nothing ran and
  the run passed. M6's notebook records the same mistake.
- Cost: a few minutes; it was noticed because the result was surprising.
  A change that really was not caught and one that was never tried look
  the same in the output.
- Would have prevented it: the script that applies a temporary change
  should fail unless at least one test ran.
- Fix belongs in: the agent's own practice (the script is not kept in the
  repository); it could be a line in the project's notes on temporary
  changes.

## 2026-12-22T19:53-08:00 — Fixes the project had already made, not carried to new code

- Chapter: M8.
- What happened: three of the review's findings were things this project
  had found and fixed before, in a neighboring file, and the new git
  launch did not have them: killing a command's process group when it
  ends well (`secret.rs`), marking stray descriptors close-on-exec before
  an exec (M3, after CI showed it), and not forking to search for a
  program in a test binary (M4b). The builder had read all three files
  at the opening and had called `settle_before_fork` for the third in the
  production path, but not in the test helpers.
- Cost: three findings, three fixes, four tests.
- Would have prevented it: before writing a new place that starts a
  process, list what every existing place that starts one does (how it
  ends the group, what it lets the child inherit, how it finds the
  program), and either do each or say why not.
- Fix belongs in: the agent's own practice; and the project's
  `AGENTS.md` could carry that list as a short "starting a process"
  convention, since it now has four launches that must agree.

## 2026-12-22T19:53-08:00 — A test that accepted two answers

- Chapter: M8.
- What happened: a test for the limit on a repository's file count was
  written to pass on either of two refusals, because the builder had not
  worked out which one the code would give. It passed on the one that
  did not exercise the limit. A second test's name said "every kind of
  change" and a third's "only the environment it is given"; neither
  showed that. The review found all three.
- Cost: three findings.
- Would have prevented it: an assertion that accepts two outcomes is a
  note that the behavior is not understood yet; find out which before
  committing. And name a test for what its assertions can fail on.
- Fix belongs in: the agent's own practice.

## 2026-12-23T15:06-08:00 — Three commits on the strength of one test file

- Chapter: M9.
- What happened: the example configuration and its fixture were changed
  and only `cargo test --test runner_check_config` was run before
  committing. A unit test in the library that reads the same fixture
  asserts the text holds no "recipes", and the fixture's new header
  comment said the word. The whole suite was first run three commits
  later and failed.
- Cost: one fix commit, and three commits on the branch at which the
  library suite fails.
- Would have prevented it: before committing a change to a file that
  tests include, search for every `include_str!` of it and run every test
  target that has one; or run the whole suite before each commit, which
  takes under a minute here.
- Fix belongs in: the agent's own practice. The project's checks are
  already listed in `AGENTS.md`; they were not run at the checkpoint.

## 2026-12-23T15:06-08:00 — A placeholder copied from a test fixture

- Chapter: M9.
- What happened: the example configuration needed an approver table with
  "obviously fake values". The builder copied the key an existing test
  uses, trusting that test's comment that the P-256 base point is
  "nobody's". Its private key is 1. An automated security check caught it
  before the branch left the session.
- Cost: one finding, one fix commit, a reworked test.
- Would have prevented it: a placeholder for a credential in a file people
  copy should be text that cannot load, not a value that can; and a
  "well-known constant" used as a public key should prompt the question of
  who knows its private half.
- Fix belongs in: the agent's own practice; the project's backlog has B70
  for the runner accepting such a key.

## 2026-12-23T15:06-08:00 — Notebook entries written at the end

- Chapter: M9.
- What happened: the M9 chapter's entries were written at the checkpoint,
  not as the work happened, and the clock was first read after the suite
  ran. The times on the earlier entries are estimates, and the chapter
  says so.
- Cost: none measured; a crash before the checkpoint would have lost the
  dead end and the two decisions.
- Would have prevented it: opening the chapter, with a clock reading,
  before the first edit, as the lab-notebook skill says.
- Fix belongs in: the agent's adherence to the `lab-notebook` skill.

## 2026-12-23T15:30-08:00 — The test that would have found the fault was the one never run

- Chapter: M9.
- What happened: from M3 on, the plan carried an ignored test as "has
  never passed anywhere" and deferred it to the last milestone, five
  milestones later. Its first run failed on a fault (no `/bin` in the
  sandbox) that made every shell-script recipe unable to start in every
  build in between. Each milestone's evidence said so plainly and each
  was still closed as complete.
- Cost: none in a deployment, because the rollout rule held the runner
  back; five milestones built on a path that had not once run.
- Would have prevented it: when a milestone's central path cannot run on
  the build machine, make reaching a machine where it can a dependency of
  that milestone, not of the last one; CI runs on Linux and could have run
  the ignored test as the current user from M3.
- Fix belongs in: the plan's shape (an early Linux gate), and CI (run the
  sandbox test that needs no root).

## 2026-12-23T15:40-08:00 — A general sentence written beside its own exception

- Chapter: M9.
- What happened: the systemd unit's comment said the stop behavior of a
  runner with no recipes was "not measured". The install checklist, edited
  in the same commit, said without qualification that a stop finishes the
  Terraform step in progress. The review rated the second sentence high.
  The evidence file likewise said "only documents changed since the Linux
  run" without `git log` having been read after a merge.
- Cost: one high and one medium finding, a measurement on the Linux host,
  a fix commit.
- Would have prevented it: when one document carries a caveat, search the
  other documents changed in the same commit for the claim the caveat
  limits; and derive "what changed since X" from `git diff X --stat`, not
  from memory of one's own commits.
- Fix belongs in: the agent's own practice.

