# Practice rerun and 4 new apps: result and bug log

23 December 2026, live version 6dea2d6, through the normal customer chat. The fixes listed here were written afterwards and have not been tried with the live AI yet.

## Practice: the 9 lost apps plus BlazeDemo and Toolshop

Practice only, not a score: TestPilot was fixed on these apps. Verdicts were checked against the run steps and the page text they quote.

| App | 22 December | 23 December | Cost |
|---|---|---|---|
| HTML form | wrong | right: works | €1.02 |
| GlobalSQA bank | wrong | right: works | €0.23 |
| RealWorld Conduit | would not commit | right: works | €0.13 |
| TutorialsNinja | false bug | right: works | €0.42 |
| Juice Shop | false bug | right: "your app is down" (error 503) | €0.58 |
| UI Testing Playground | false bug | right: works | €0.23 |
| AcademyBugs | missed the bug | right: wrong total found | €0.22 |
| WebDriverUniversity | never ran | right: works | €0.32 |
| DX Hotels | false bug | right: works. But it searched 24-26 December instead of next month and did not say so | €2.06 |
| BlazeDemo | right | right: real bug found | €0.71 |
| Toolshop | right | right: real bug found | €0.54 |

## 4 new apps

The true results were established separately with hand-written scripts.

| App | Test | TestPilot said | Correct? | Truth |
|---|---|---|---|---|
| Sweet Shop | Journey | works | yes | basket £1.95 |
| Sweet Shop | Checkout | unsure | **no** | real bug: £21.99 instead of £3.99 |
| Sweet Shop | Click-everything | 2 faults + 1 dead button | partly | missing image and "/bout" link are real; "Add to Basket" works |
| Hotel Planisphere | Journey | works | yes | $75 on both pages |
| Hotel Planisphere | Checkout | unsure | **no** | works: $160 |
| Hotel Planisphere | Click-everything | 1 dead button | **no** | the option was already selected |
| ATID Store | Journey | works | yes | sorted correctly |
| ATID Store | Checkout | works | yes | 160 for two |
| ATID Store | Click-everything | 9 broken, 1 dead | **no** | the error came from TestPilot's own Escape key |
| Kanban | Journey | unsure | **no** | real bug: the X on an empty subtask does nothing, so a task with one subtask cannot be saved |
| Kanban | Click-everything | 20 dead | **no** | an open window covered the page; boards and "Hide Sidebar" work |

Journey and Checkout: 4 of 7 right, no false bug. Click-everything: 0 of 4 fully right.
Not run: Multi-role and Security check (need logins; another day). Checkout does not apply to Kanban.

Cost: €13.09 for 18 test runs (€6.61 of it on the new apps), median €0.56, from €0.13 to €2.20, plus about €0.02-€0.08 per look around.

## Causes and fixes

1. The second tester did not list buttons built as links without an address, nor the nameless X beside an empty box. `lib/recheck.js`
2. "Reserve room" on a list of rooms was taken for the payment step, by both testers. `lib/booking-entry.js`
3. The first tester did not follow a page that opened in a new tab. `lib/page-truth.js`
4. A sorted list looked like "nothing new", and the end of the page was not reported: 45 useless scrolls. `lib/recheck.js`
5. A box was not found when the frame around it carries the same hint text. `lib/page-truth.js`
6. Click-everything called working buttons dead or broken. Now: compares the words and what is on screen, knows an option that is already selected, ignores errors caused by its own Escape key, skips controls parked outside the page, and clicks once more on a fresh page before it says "does nothing". `lib/sweep-look.js`

## Open

- A date the customer asked for ("next month") can be replaced without saying so (DX Hotels).
- The price text on the site says €0.10-€0.50 per test. About half of these runs cost more.
