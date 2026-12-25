# Stop and report (order of the user, session 12)

Stop developing now. Start no new work, no new builds, no new CI runs, no test runs.
1. Stop the background commands and winlinux processes that YOU started (by id).
2. Commit everything in your worktree as it is on your branch (`git add` your source, fixtures, workflows and docs, no logs):
   `wip: <area>, stopped by the user` plus the usual last line. Say in the message whether it builds. Do not push.
3. Answer with your report, at most 900 words, facts only, "not checked" where you did not check:
   - **Branch and commits**; does the last commit build; which tests ran on exactly that code, with what result.
   - **Approach**: the design you chose, what you tried or measured and rejected, and why (numbers).
   - **Findings and root causes**: one line each: symptom, cause, fix, and the state (fixed + tested / fixed, not tested /
     cause known, not fixed / only suspected).
   - **State of the work**: done, half done (file and function where the next one continues), not started.
   - **Traps** for the one who continues, and conflicts to expect when merging.
   - **LTP tests** that should pass now (only those with a reason to believe it).
