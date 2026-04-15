# SCALER NoSQL Injection Demo

This project is a static security demo that shows how NoSQL Injection works in realistic login and product search flows.

## Problem Statement

The vulnerable backend pattern from `NoSQL.txt` is:

```javascript
db.users.find({ username: req.body.username, password: req.body.password })
```

If attacker-controlled JSON objects are accepted directly, MongoDB operators such as `$ne` and `$where` can modify query logic and bypass controls.

## Solution Overview

This site demonstrates vulnerable request handling where raw client JSON is merged into query filters.

The demo includes:

1. **Login endpoint simulation** (`/api/auth/login`)
2. **Catalog search simulation** (`/api/catalog/search`)
3. **Activity stream** showing request body, built query, result, and security impact
4. **Defense checklist** for mitigation

## Interception Flow

- Open the demo and use the intercepted request body editors.
- Input your own payloads and replay them in vulnerable execution mode.
- Observe the activity stream for query construction behavior.
- A run flag is shown after every replay in the Scaler SOC Flag Console.

## Defensive Fixes

- Enforce schema validation for request body fields (`string` only where required).
- Reject any object where scalar input is expected.
- Avoid JavaScript-evaluating operators like `$where`.
- Use allow-listed input patterns and least-privilege DB accounts.
- Keep query shape controlled by server code, not user-provided objects.

## Run Locally

Open `index.html` in a browser.

## Notes

- This project is for legal security education only.
- The app is fully static and does not execute real backend attacks.
