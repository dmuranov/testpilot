# The testers' rules: what each one protected, and where it is now

Until 2026-12-23 the first tester worked under about 40 separate rules. Some were
sentences in its instructions, some were code that overruled it ("BLOCKED", "STOP
clicking"). Each was written after one app went wrong, and on the next app it often
stood in the way. On 4 new apps, 3 of 7 journeys ended "Unsure" and none of the 4
Click-everything reports was fully right.

Nothing was dropped. Every rule was traced back to what it protects and put in one of
four places:

- **Guide**: plain words in `lib/tester-guide.js`. `HOW_TO_WORK` goes to both testers,
  `HOW_TO_JUDGE` to both testers and to every judge.
- **Note**: the program tells the tester what it noticed, once. If the tester wants the
  same thing again, it goes through.
- **Hard stop**: code, always. No tester can talk its way past it.
- **Cost brake**: code, so a run cannot go on for ever.

## Instructions that became plain words

| Old rule | What it protects | Now |
|---|---|---|
| How web forms behave; form completeness (16) | Half-filled forms, filling the same box again and again because the page "says nothing" | Guide |
| The live turn is the ground truth (19) | Acting on an old picture | Guide, first line |
| Read the visible buttons (3) | Missing a button that is there | Guide, and the reverse too: the list misses things, the screenshot decides |
| Go to the right page first (4), act on the right record (5) | Pressing the same button on the wrong item | Guide, and a note ("WRONG ITEM?") |
| File upload windows (6a) | Getting stuck where a file is asked for | Guide; a sample file is supplied by code |
| Empty lists with an action button (6b) | Reporting an empty list as a fault | Guide |
| Entity renames (11) | Losing a quote that became a job | Guide, and asked for once at the end |
| Session scope (11) | Judging other people's records | Guide |
| Verify each condition on its own (12) | "Broken" because two things are not on one screen | Guide |
| Scrolling discipline (13) | Scrolling without a goal | Description of `scroll` and `scroll_to`; note |
| Dismissing panels (13) | Fighting a window that does not close | Guide; note after 3 failed attempts |
| Do exactly the asked scope (14) | Doing more than asked in a real app | Guide; the customer's number is a hard stop |
| Status tabs (15) | "The record is gone" when it moved to another tab | Guide |
| State change or side action (15) | Taking "Email a copy" for "Accept" | Guide |
| Stay logged in (16) | Losing the session half way | Guide and hard stop |
| Check the steps before a downstream bug (17) | Blaming the app for data that was never saved | Guide |
| Intent, not the app's words (18) | "There is no Close button" when it is called Finish | Guide |
| Known state, seed and tear down (20) | Checks that mean nothing without starting data | "Your own test data" in the instructions |

## Code that overruled the tester

| Old code | What it protects | Now |
|---|---|---|
| DUPLICATE FILL BLOCKED, field-fill cap | The same record sent twice | Note, given once. Skipped only while the box still holds the text |
| CLOSE BLOCKED | Endless tries to close a window | Note; a click by position is always allowed |
| REPEATED CLICK | Endless clicks on a name that is not found | Note that points to `click_at` |
| Re-handle block (buttons and dropdowns) | One item counted twice | Note |
| "Nothing changed, STOP clicking", loop hints | Money spent on standing still | Said as information; the frozen-screen stop stays as a cost brake |
| Done too early | Giving up at the first difficulty | Note, given once |
| Window with two choices was confirmed by code | Speed | **Taken over by the tester.** The code also confirmed "Delete / Cancel" and "Send / Cancel", past every stop |

## Hard stops (code)

One function each, used for every way of pressing something: by name, by position, and the
button after a filled form. That last one went past all of them until now.

- Paying, booking or ordering, where the test must stop before it
- Deleting, unless the customer asked for it or the record is a TP-TEST one. A button
  without a name is also checked by its picture's class, and a delete request it tries to
  send is stopped before it leaves the browser
- Signing out
- Creating an account, when a password box is on the page and nobody asked for one
- Typing a password that was not given
- The customer's own number of items

## Cost brakes (code)

| Setting | Default |
|---|---|
| `TESTPILOT_RUN_BUDGET_EUR`, one test | 1.50 |
| `TESTPILOT_RECHECK_BUDGET_EUR`, second tester | 1.00 |
| `TESTPILOT_SWEEP_CONFIRM_BUDGET_EUR`, second looks in Click everything | 0.50 |

## New on the same day

- **Click what you see.** `click_at` clicks a position on the screenshot, `type` writes
  there (`lib/by-sight.js`). What lies at that point is looked up first, and the hard
  stops judge it by its own name. A run that used it is not saved for replay, because
  positions move.
- **No alarm without a second look.** Click everything only notes a suspicion. The AI
  tester opens the page fresh and uses that one control (`lib/sweep-confirm.js`). It is
  reported only if the AI says it is broken, really used it, and the page agrees.
  Everything else is listed as "not sure", with no alarm and no fix to paste. The cost is
  logged as `[cost] everything …` and kept in the report as `confirmCostEur`.
