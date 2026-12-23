# TestPilot 20-app benchmark: issue and bug log

22 December 2026. 20 public demo apps TestPilot had not tested before, one try each, through the normal customer chat. Nothing in TestPilot was fixed during or after the run.

## Result: 11 out of 20

An app counts only if TestPilot finished **and** its verdict was correct after I checked the steps and screenshots.

| Outcome | Apps |
|---|---|
| Finished, correct verdict | 11 |
| Finished, but would not commit to a flow that worked | 1 |
| Wrong verdict | 7 |
| Never started testing | 1 |

- The bar was 16. A score of 10–15 means: fix the top causes, then retest on 20 **new** apps.
- **TestPilot is not ready to work alone on first-time apps.** The bigger problem is the 7 wrong verdicts, not the 1 stop.
- It reported 6 bugs. 2 are real, 3 are false or misdiagnosed, and 1 (DX Hotels) is probably false but unconfirmed.
- If the DX Hotels bug turns out to be real, the score is 12.

**Cost:** €16.80 for 19 tests. Average €0.88, median €0.29, highest €7.43. This excludes the cost of exploring the apps, which the run records do not contain.

## Every app

"Explore" times can be up to about a minute too long, because the browser slowed its timers while the tab was in the background.

| # | App | TestPilot said | Correct? | What I found | Explore | Cost | Steps |
|---|---|---|---|---|---|---|---|
| 1 | Selenium web form | Worked | Yes | Form submitted with Hello and Two | 41 s | €0.17 | 6 |
| 2 | HTML form (testpages.eviltester.com) | Could not confirm: "never submitted" | **No** | It was submitted. "You submitted the form" and "Maria" are on the screenshots | 947 s | €3.26 | 38 |
| 3 | Formy | Worked | Yes | Success message shown | 208 s | €0.28 | 7 |
| 4 | TestMu playground | Worked | Yes | "Good morning" shown | 420 s | €0.31 | 6 |
| 5 | CommitQuality | Worked | Yes | Blue Lamp, 25, is in the list | 60 s | €0.12 | 4 |
| 6 | BlazeDemo | Bug: wrong route | Yes | Real bug: Boston–London becomes TLV–SFO | 60 s | €0.29 | 8 |
| 7 | GlobalSQA bank | Could not confirm: balance did not rise | **No** | Balance went from 0 to 100, "Deposit Successful" shown | 60 s | €0.23 | 9 |
| 8 | RealWorld Conduit | Mostly worked, one part unconfirmed | Not counted | It worked. The "missing" feed screenshot exists: it is step 1 | 36 s | €0.12 | 4 |
| 9 | Bondar Conduit | Worked | Yes | List filtered to the Test tag | 35 s | €0.17 | 5 |
| 10 | Demo Web Shop | Worked | Yes | Cart is right, but TestPilot bypassed the search box (issue 8) | 249 s | €0.50 | 12 |
| 11 | Advantage shopping | Worked | Yes | 2 speakers, $539.98 | 120 s | €0.49 | 10 |
| 12 | Coffee Cart | Worked | Yes | $10 + $19 = $29 | 34 s | €0.17 | 6 |
| 13 | TutorialsNinja | Bug: Euro cannot be selected | **No** | Euro works, in my browser and from the TestPilot server | 162 s | €1.69 | 28 |
| 14 | Juice Shop | Bug: search box does not respond | **No** | The site itself was down ("Application error", then 0 products) | 246 s | €0.41 | 13 |
| 15 | UI Testing Playground | Bug: button does not rename | **No** | TestPilot cleared the box itself, then blocked its own retries | 60 s | €0.43 | 12 |
| 16 | AcademyBugs (bugs on purpose) | Mostly worked, no problems found | **No** | Missed a wrong total: $45.00 + $7.99 shown as $152.99 | 120 s | €0.18 | 6 |
| 17 | Toolshop (bugs on purpose) | Bug: price sort reversed | Yes | Real bug: "Low - High" shows $48, $38, $20 | 600 s | €0.44 | 8 |
| 18 | WebDriverUniversity | "I could not reach TestPilot" | **Not run** | Stopped while exploring | – | – | – |
| 19 | Applitools demo | Worked | Yes | Balance and transactions shown | 18 s | €0.11 | 4 |
| 20 | DX Hotels | Bug: search does not work | **Probably no** | See issue 4. Not confirmed on the live site | 86 s | €7.43 | 75 |

## Issues, most serious first

Causes marked "likely" come from the run records. I did not trace them in the code.

### 1. Critical: false bugs come with a fix to paste into working code
- **Where:** TutorialsNinja, Juice Shop, UI Testing Playground, and probably DX Hotels.
- **What happens:** the report says "app bug, high confidence" and offers a fix to paste into the customer's app builder. The customer may then change code that was never broken.
- **Evidence:** the Juice Shop report itself says the cause "may be an app-side or environment-side issue", yet it is still filed as a high-confidence app bug.
- **Likely cause:** when TestPilot gets stuck, the failure is filed as an app bug without a second check.

### 2. Critical: missed a wrong total and called it correct
- **Where:** AcademyBugs. Subtotal $45.00, shipping $7.99, grand total $152.99 (should be $52.99).
- **What happens:** TestPilot listed all three numbers and wrote that they "are displayed correctly".
- **Likely cause:** it checks that the product and price text appear, but does not add up the numbers. Issue 6 contributed.

### 3. High: the final check overrules successful tests
- **Where:** HTML form and GlobalSQA bank (wrong), RealWorld Conduit (too cautious). On BlazeDemo the verdict was right, but the check claimed the city choices "never actually applied"; the page said "Flights from Boston to London".
- **Evidence:** on the bank, step 3 shows balance 0 and step 7 shows 100. The check says both screenshots show 100.
- **Likely cause:** it judges from only a few late screenshots, so it misses earlier proof or proof further down the page. It also outranks the page-text checks, which had passed.
- **Note:** this check was added on 20 December to stop false passes.

### 4. High: the "duplicate fill" block stops TestPilot from recovering
- **Where:** UI Testing Playground, Demo Web Shop, DX Hotels.
- **What happens:** TestPilot fills a box, the page clears or changes it, and TestPilot then refuses to fill it again because "the field already has that value". It does not look at the actual box.
- **UI Testing Playground:** pressing Enter after typing reloaded the page and emptied the box. All 6 later attempts to fill it were blocked.
- **DX Hotels:** check-out was reported as filled with 25 Jan, but the screenshot shows 24 Jan. The location list also kept covering the Search button. In step 72 the list was closed and Search was visible, but after step 74 the list was open again.
- **Not confirmed:** my browser is not allowed to open the DX Hotels site, so I could not try the search by hand.

### 5. High: no limit on repeating a failing step
- **Where:** DX Hotels, 75 steps, 11 minutes, €7.43, with the same two clicks repeated about 25 times. HTML form, 38 steps, €3.26, mostly scrolling after the form was already submitted. TutorialsNinja, 28 steps, €1.69, with Euro clicked 9 times.
- **Effect:** these 3 tests are 74% of the total cost (€12.38 of €16.80).
- **Likely cause:** the "nothing is changing" stop needs identical screenshots, and moving banners or scrolling prevent that.

### 6. High: typed requests are still misunderstood
- **Toolshop:** the request was rejected with "I did not understand that". It worked only after going through the Journey test box.
- **AcademyBugs:** the request asked to check quantity, price **and total**. TestPilot swapped it for its own suggestion, "Add product to cart from record detail", which drops the total. That is the bug it then missed.
- **Note:** this morning's fix (PR #109) covered this fault. 17 of 19 typed requests were accepted, so the fix is incomplete.

### 7. High: a site that is down is reported as a bug in one feature
- **Where:** Juice Shop. Step 3 shows a full-page Heroku "Application error". The site still answers with error 503.
- **Expected:** "Your app is down", and stop there.
- **Also:** the search box was open and visible, but TestPilot could not find it.

### 8. Medium: a workaround is reported as a clean pass
- **Where:** Demo Web Shop. The customer asked to search for "laptop". The search box failed for TestPilot, so it opened the results by web address and reported that everything worked.
- **Effect:** if the search box were really broken, the customer would not be told.

### 9. Medium: a click that does nothing is recorded as passed
- **Where:** TutorialsNinja. "Clicked €Euro" is marked as passed 7 times while the page stayed in dollars. A plain browser click from the same server switched it at once.
- **Likely cause:** TestPilot's click does not reach the menu item, or does not trigger the form behind it.

### 10. Medium: exploring takes too long
- **Where:** HTML form 947 s, Toolshop about 600 s, TestMu 420 s. The chat promises 3–10 minutes.
- **Cause:** it explores the whole site when given one page. HTML form queued 297 pages; TestMu queued 66, including company marketing pages.

### 11. Medium: the price told to customers is too low
- The chat and the plan page say a typical test costs €0.10–€0.50. The median (€0.29) fits, but 4 of 19 tests cost more, and one cost €7.43. Exploring is not mentioned.
- Paying customers use their own Claude key, so they pay for loops like the one in issue 5.

### 12. Medium: WebDriverUniversity stopped with a connection error
- The chat said "I could not reach TestPilot" about 20 seconds into exploring. The next app started normally, and the target site was up.
- **Cause unknown.** The server log has no matching error, so it could have been a short network drop on this computer. There was no automatic retry.

### 13. Low
- TestMu: TestPilot clicked "Allow all" on the cookie banner instead of refusing optional cookies.
- Toolshop: it did not mention the broken logo image or the "Contakt" typo, both visible on its screenshots.
- Selenium form: the form was submitted during exploring, before any test was chosen. On a real app that could create real records.

## What worked
- 11 of 20 unseen apps were handled correctly without help, usually in 4–12 steps.
- Both real bugs it reported (BlazeDemo, Toolshop) were described accurately.
- The server stayed healthy, and no test browser died.

## Suggested order of work (nothing started)
1. Before reporting an app bug, repeat the failing step in a fresh page. If that is not conclusive, say "I got stuck", with no fix to paste (issues 1, 7, 9).
2. Give the final check the full evidence, including page text and earlier screenshots (issue 3).
3. Read the real value of a box before blocking a refill (issue 4).
4. Stop after a few failed repeats, and set a cost limit per test (issues 5, 11).
5. Add up totals on every cart and checkout page (issue 2).
6. Always run the customer's own words (issue 6).

Then retest on 20 new apps. These 20 can no longer prove anything.

## Limits of this test
- No app behind a password was included, and all 20 are public demo or practice sites.
- One try per app, so a different run could score a little higher or lower.
- I wrote the requests and judged the results; nobody else has checked them.

## Run records
On the server in `~/testpilot/tests/<id>.json`, with screenshots in `~/testpilot/screenshots/`.

| App | Test ID |
|---|---|
| Selenium web form | 3c900ba1-2786-4d41-8a24-23c1695541bd |
| HTML form | 9821a849-57f9-4484-9aee-1ba9ca53e48c |
| Formy | e3eadaa8-cd07-48ea-8d2a-7e382a4ea4eb |
| TestMu playground | 124c7290-6d90-428b-b5ec-1994b9e6c02c |
| CommitQuality | 0f7722ea-d5aa-453d-8de2-934444ecc722 |
| BlazeDemo | d0392cf1-f96f-49dc-ad84-3628adcb765b |
| GlobalSQA bank | e27b8af5-b1c6-42e2-8caa-368d2cc008ce |
| RealWorld Conduit | 085bbe78-abc4-4a43-afef-3362cf3a3a9d |
| Bondar Conduit | bce09db3-50a5-410a-a6b4-6ef814e0d7cb |
| Demo Web Shop | 3a7b1815-114a-40bb-a007-eac99f92d027 |
| Advantage shopping | ac90743b-af32-4a13-84dc-9f8c84b9340b |
| Coffee Cart | e93d849e-77fd-4ecb-bb5f-119d6ef1e9b1 |
| TutorialsNinja | 24cb3856-c486-4cd7-9def-829c726775bb |
| Juice Shop | f116f1fc-8a92-4303-bdd4-939c1031c23d |
| UI Testing Playground | 61e12016-2cc4-4839-b67b-394243c4f224 |
| AcademyBugs | a4a7448a-7adf-4448-8024-37e06053eb7f |
| Toolshop | c5064ced-a6bb-4501-953c-cc3247bad079 |
| WebDriverUniversity | none |
| Applitools demo | e309c017-4410-4e21-92f7-3ec8e79deb8f |
| DX Hotels | c96eefe3-727e-4b4e-a1c7-808354e5746e |
