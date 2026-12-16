# MCCoE SOC Analyst Program

Student site for the 16-week SOC Analyst program (CompTIA CySA+ V4, CS0-004).

## Open it

- Double-click `index.html`. Students sign in with the same name and password they use on the MCCoE Hub.
- Instructor preview with no sign-in: add `?preview=1` to the end of the address in the browser bar, for example `.../SOC-Analyst-Program/index.html?preview=1`. Preview progress is saved only in that browser.

## One-time Firebase step

Add this rule to the Realtime Database rules in the Firebase console (project `mccoe-platform-b0e80`), next to the existing `mccoe_*` entries, and publish:

```json
"mccoe_soc": { ".read": true, ".write": true }
```

Until it is published, student progress is kept on their own device and the site shows a banner saying so.

## Where to change things

- Week content, lessons, labs, quizzes: `data/weeks/week01.js` to `week16.js` (format in `docs/CONTENT-SPEC.md`)
- SOC Console alerts and answer keys: `data/console-alerts.js`
- Exam Prep questions: `data/exam-bank.js`
- Cohort start date (turns on the calendar-based "today"): `cohortStart` in `js/config.js`
