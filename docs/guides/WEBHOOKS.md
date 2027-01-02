# Signed webhooks

The node can POST each passport event to your own systems (ERP, PLM, an automation
tool). Every delivery is signed with HMAC-SHA256, so the receiver can check that it
came from your node and was not modified.

## Subscribe

```bash
odal webhook add https://hooks.example.com/odal                     # every event
odal webhook add https://hooks.example.com/odal \
  --events dpp.passport.published,dpp.passport.transferred          # selected events
```

The response contains the signing secret (`whsec_…`). It is shown once and cannot be
retrieved later; store it with the receiver. A retry with the same `Idempotency-Key` says
`secretAlreadyDelivered` in its place: if the first answer never reached you, remove the
subscription and create it again under a new key.

```bash
odal webhook list
odal webhook test <id>      # queue a signed dpp.webhook.test delivery
odal webhook remove <id>    # send nothing more, queued or new; stays listed as inactive
```

The same operations over the API need an `admin` key:

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/vault/api/v1/webhooks` | List subscriptions (secrets redacted) |
| `POST` | `/vault/api/v1/webhooks` | Create a subscription; returns the secret once |
| `DELETE` | `/vault/api/v1/webhooks/{id}` | Deactivate a subscription; what is queued for it is not sent |
| `POST` | `/vault/api/v1/webhooks/{id}/test` | Queue a test delivery |

### Events

A subscription receives the events in its filter, or every event when the filter is
`*` (the default). The subjects are listed in
[EVENT-BUS.md](../architecture/EVENT-BUS.md#subjects): `dpp.passport.created`,
`updated`, `published`, `suspended`, `superseded`, `retired`, `deactivated` and
`transferred`; `dpp.import.completed` and `dpp.import.failed`;
`dpp.obligation.effective` and `dpp.obligation.upcoming` (see
[Dated-obligation notices](#dated-obligation-notices)). The names are matched to the
letter. Any other name, and a pattern such as `dpp.passport.*`, is refused with `422`
and the list of those there are.

A test delivery is `dpp.webhook.test`. It is sent whatever the filter says.

## What the receiver gets

A `POST` with the event envelope as the body:

| Header | Value |
|---|---|
| `X-Odal-Signature` | `t=<unix-seconds>,v1=<hex HMAC>` |
| `X-Odal-Delivery` | Delivery id, stable across retries. De-duplicate on it |
| `X-Odal-Event` | The subject, for example `dpp.passport.published` |
| `X-Odal-Request-Id` | The id of the request that caused the event. Absent when no request did, as for a dated-obligation notice. Quote it to the node's operator to find the request in the logs. The signature does not cover it, so decide nothing by it |
| `Content-Type` | `application/json` |

```json
{
  "version": 1,
  "eventId": "0198f2c4-5a1b-7e3d-8c2f-1a9b3c5d7e0f",
  "eventType": "dpp.passport.published",
  "timestamp": "2026-07-11T10:30:00Z",
  "operatorId": "self_hosted",
  "data": { "passportId": "…", "status": "active", "qrCodeUrl": "…" }
}
```

## Verify the signature

`v1` is the hex HMAC-SHA256 of `"{t}.{raw body}"` under the subscription secret.
Compute it over the raw request bytes, not re-serialised JSON. Compare in constant
time, and reject a `t` older than a few minutes to limit replay.

### Node.js

```js
const crypto = require("crypto");

function verify(secret, header, rawBody, toleranceSec = 300) {
  const parts = Object.fromEntries(header.split(",").map((p) => p.split("=")));
  const expected = crypto
    .createHmac("sha256", secret)
    .update(`${parts.t}.${rawBody}`)
    .digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(parts.v1 ?? "");
  const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
  const fresh = Math.abs(Date.now() / 1000 - Number(parts.t)) < toleranceSec;
  return ok && fresh;
}
// With Express, use express.raw({ type: "application/json" }) so req.body holds the raw bytes.
```

### Python

```python
import hashlib, hmac, time

def verify(secret: str, header: str, raw_body: bytes, tolerance: int = 300) -> bool:
    parts = dict(kv.split("=", 1) for kv in header.split(","))
    expected = hmac.new(secret.encode(), f"{parts['t']}.".encode() + raw_body,
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, parts.get("v1", "")):
        return False
    return abs(time.time() - int(parts["t"])) < tolerance
```

### Go

```go
func Verify(secret, header string, rawBody []byte, tolerance time.Duration) bool {
    parts := map[string]string{}
    for _, kv := range strings.Split(header, ",") {
        if k, v, ok := strings.Cut(kv, "="); ok {
            parts[k] = v
        }
    }
    mac := hmac.New(sha256.New, []byte(secret))
    mac.Write([]byte(parts["t"] + "."))
    mac.Write(rawBody)
    expected := hex.EncodeToString(mac.Sum(nil))
    if !hmac.Equal([]byte(expected), []byte(parts["v1"])) {
        return false
    }
    ts, err := strconv.ParseInt(parts["t"], 10, 64)
    if err != nil {
        return false
    }
    return time.Since(time.Unix(ts, 0)).Abs() < tolerance
}
```

## Delivery behaviour

| Behaviour | Detail |
|---|---|
| Queueing | Deliveries are queued in the same transaction as what raises them: the passport change, the import job's result, or the obligation notice's record. A change that committed has its deliveries queued, and one that rolled back has none |
| Pace | The node looks for due deliveries every 30 seconds and sends those of one receiver one after the other. Receivers do not wait for each other |
| Time limit | 10 seconds for an answer |
| Retries | Any non-`2xx` answer, no answer, or a name that does not resolve is retried with exponential backoff (2, 4, 8 … seconds, capped at one hour, with ±25% jitter) |
| An unavailable receiver | After no answer, a `429` or a `503`, the rest of its queue waits for the next look, 30 seconds later. Any other answer is about that one delivery, and the next is sent at once |
| Giving up | Three days after the delivery was queued, and not before it was tried 8 times or its receiver was unavailable for three days. It is then marked `exhausted` and not sent again |
| Removal | What is queued for a removed webhook is marked `cancelled` and not sent |
| Duplicates | Possible, for example when the node stops after your `2xx` but before recording it. De-duplicate on `X-Odal-Delivery` |
| Order | Not guaranteed; retries reorder. Use the envelope's `timestamp` |
| Redirects | Not followed. A `3xx` counts as a failed attempt, because the redirect target was never checked. Subscribe the final URL |

Answer `2xx` as soon as the delivery is stored on your side, and process it
afterwards.

## Dated-obligation notices

With `OBLIGATION_NOTICES=on` the node announces the dated obligations in its
obligation calendar: passport start dates, content requirements, minimum shares and
substance restrictions. Two event types carry them:

- **`dpp.obligation.effective`**, on the UTC day the obligation takes effect;
- **`dpp.obligation.upcoming`**, `OBLIGATION_NOTICE_LEAD_DAYS` days before it
  (default `90,30,7`). `data.leadDays` says which.

Both carry the same envelope as every other event. `data.obligation` is the
calendar's entry for the obligation:

```json
{
  "version": 1,
  "eventId": "0130b7e4-81bd-56c8-9598-1a9a287fa8e5",
  "eventType": "dpp.obligation.upcoming",
  "timestamp": "2027-07-19T00:00:00Z",
  "operatorId": "self_hosted",
  "data": {
    "obligation": {
      "id": "battery.due-diligence-report",
      "date": "2027-08-18",
      "kind": "contentRequirement",
      "citation": "Regulation (EU) 2023/1542 Art. 48(1), as replaced by Regulation (EU) 2025/1561, and Annex XIII point 1(d)",
      "summary": "The passport of a battery placed on the market from this date carries the address of its operator's due diligence report, unless Art. 47 takes the operator or the battery out of the due diligence chapter.",
      "productGroup": "battery",
      "categories": ["ev", "lmt", "industrial"],
      "basis": "sourced"
    },
    "leadDays": 30
  }
}
```

The day itself is the same shape with `eventType` `dpp.obligation.effective`, and no
`leadDays`. A `bundle` object appears in `obligation` only for an obligation a signed
ruleset added, naming the bundle it came from.

What to rely on:

- **Once per notice.** Each notice is recorded in the node's database in the same
  transaction that queues its deliveries, and a notice already recorded is never
  queued again. A node that was down on the day sends the notice on restart. Two
  nodes over one database send each notice once.
- **A stable `eventId`.** It is a name-based UUID of the obligation, its date, its
  kind and the lead time, so a redelivery, or a notice seen twice, carries the same
  id. A postponed date has a new id and is announced again under its new date.
- **`timestamp` is the start of the notice day in UTC**, not the moment of sending,
  so a redelivery has the same body. Each attempt signs its own sending time with
  that body, so a retry's signature differs: de-duplicate on `eventId`, never on
  the signature.
- **Only sourced dates.** `basis` is always `sourced`. A date no adopted text fixes
  is never announced.
- **A missed upcoming notice is caught up only while its obligation is ahead.**
  When the node was down across a lead time, the next pass sends that notice as
  long as the obligation's date has not been reached, so it can arrive after its
  own lead day. Once the date is reached it is skipped, because the day itself
  announces the obligation, and a notice saying "in seven days" about a date
  already past would mislead.
- **No passport count.** Every obligation here binds products placed on the market
  from its date, so on the day it reaches no passport already published.
  `productGroup` and `categories` say which products it concerns. An absent
  `categories` means the source does not narrow it, not that every category is
  reached.
- **The first pass covers the day it runs on.** Switching notices on does not replay
  the calendar's history.

`GET /vault/api/v1/obligations?from=&to=` (any scope) shows the same calendar in a
window, with each notice and whether and when the node recorded it.

## Security

- Receiver URLs must use `https` and resolve to a public address. The host is
  re-resolved at every delivery and the connection is pinned to the approved
  addresses, so a name that later points at an internal address (including through
  DNS rebinding) is refused.
- `WEBHOOK_ALLOW_PRIVATE_TARGETS=true` allows private addresses and plain `http`, for
  a self-hosted node delivering inside its own network. Do not set it on a node that
  untrusted users can configure.
- The node stores the signing secrets in order to sign deliveries. Encrypt the
  database and its backups at rest.
