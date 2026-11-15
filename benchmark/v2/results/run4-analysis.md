# Run 4: after D106 (attacks from a logged-in session that write no file)

Run 4 used main `d2c0652` plus the D106 change, on the same benchmark, scorer and webroots as runs 2 and 3. The rules were written in `PREREG.md` before the run, including the expectation that held-out would not change.

Raw output: [`run4.txt`](run4.txt), [`run4.json`](run4.json).

## Result

| Split | Fully correct | Step recall | Root cause correct | False accusations |
|---|---|---|---|---|
| dev (8) | 6/8 (run 3: 6/8) | 1.00 (run 3: 0.91) | 6/8 (run 3: 6/8) | 0 (run 3: 0) |
| held-out (4) | 2/4 (run 3: 2/4) | 0.83 (run 3: 0.83) | 2/4 (run 3: 2/4) | 0 (run 3: 0) |

**Held-out did not move.** That was the stated expectation. The number of fully correct scenarios did not move on dev either: the only change is that s03's three expected steps are now in the timeline.

## What changed, and what did not

- **s03 (dev): 0/3 steps → 3/3, root cause still "missed".** The address logs in, opens the news editor, runs sqlmap 18 times against `save-news`, and sends one more POST. Run 3 had no timeline at all for it; the sqlmap requests were one row among the background scanners. Now the login, the page, the tool run (one event) and the last POST are reported as an attack from a logged-in session, and the address is an IOC.
- **The root cause is not claimed on purpose.** The injection is in a POST body, and the proof in the recording is a database delay. Neither is in an access log. Naming the last POST as the entry point would match the answer key and would be a guess, so the tool says the attack's outcome is not visible.
- **s06 (held-out) is still missed** and **s09 is still "alternative"**. Their reports were not read.
- **s07 is still "alternative"**, as in run 3 (D94).

## Read with care

- **The s03 gain is post-hoc.** D106 was built by reading s03. Its conditions were then tightened on real logs, not on v2.
- **This run carries every change since run 3** (D95 to D105 as well). None was built from a held-out scenario, and held-out did not change, so there is nothing to attribute.
- **Checked outside v2 before the run.** The first version of the rule accused a scanner on two Organization Y sites that answer 200 with one page to every URL. After two added conditions (the login must be a POST; an answer counts only if its size differs from what the address got before logging in), 25 of 25 outside runs (three DFIR cases, Organization X, 21 Organization Y sites) give the same result as main.
- **Login detection grew by one pattern.** A POST with no query to the front page of an admin area (`/admin/index.php`) now counts as a login attempt, because phpMyFAQ logs in there. On the dev scenarios and the outside cases this changed nothing else.
- **What would move held-out is not known**, because the held-out reports stay unread. s06's one-line summary names a file read through a traversal; whether it comes from a logged-in session with enough flagged requests for D106 is not something this run can say.
