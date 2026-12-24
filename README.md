# bola-probe

[![CI](https://github.com/kazeemabubakri20255-prog/bola-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/kazeemabubakri20255-prog/bola-probe/actions/workflows/ci.yml)

A command-line tool that tests an API for **broken object-level authorization**
(BOLA, also called IDOR): the case where an API checks *who you are* but not
*whether this object is yours*.

BOLA is first on the [OWASP API Security Top 10 (2023)](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/).
Scanners miss it because the vulnerable response looks like a normal success: `200 OK` with valid data.
It's just someone else's data.

> **Authorized use only.** Run this against systems you own or have written permission to test.

## How it works

You describe a few identities (for example two users and an anonymous client) and some objects
whose owners you know. For every object, bola-probe:

1. requests it as the **owner** to record a baseline response;
2. requests it again as **every other identity**;
3. compares each response with the baseline.

| Verdict | Meaning |
|---|---|
| `vulnerable` | A non-owner got a 2xx response matching the owner's body (at or above `similarity_threshold`) |
| `review` | A non-owner got a 2xx response that *differs* from the owner's. It could be a partial leak, or an error page served with 200. Check it by hand |
| `enforced` | The request was refused (any non-2xx status) |
| `no-baseline` | The owner couldn't read its own object, so nothing can be concluded |

If you list a **marker** for an object (a value only its owner should ever see, such as their
email or an order reference), finding it in another identity's 2xx response is direct evidence
of a leak: the verdict is `vulnerable` even when the body is shaped differently. The `WHY` column
says what decided each verdict.

JSON bodies are compared after sorting keys and removing the fields listed in `ignore_fields`
(timestamps, request IDs), so volatile values don't hide a match.

## Install

```bash
git clone https://github.com/kazeemabubakri20255-prog/bola-probe
cd bola-probe
pip install -e .
```

Requires Python 3.10+. Dependencies: `httpx`, `pyyaml`.

## Try it on the demo API

`examples/demo_api.py` is a small local API (standard library only, bound to `127.0.0.1`)
whose `/api/orders/{id}` endpoint forgets to check ownership. `/api/users/{id}` checks it correctly.

```bash
python examples/demo_api.py &
bola-probe examples/demo.yaml
```

Real output:

```text
VERDICT     REQUEST               OWNER  AS         STATUS      WHY
vulnerable  GET /api/orders/1001  alice  bob        200 -> 200  marker '12 Akoka Rd' in response
vulnerable  GET /api/orders/1002  bob    alice      200 -> 200  marker '4 Yaba St' in response
enforced    GET /api/orders/1001  alice  anonymous  200 -> 401  status 401
enforced    GET /api/orders/1002  bob    anonymous  200 -> 401  status 401
enforced    GET /api/users/alice  alice  bob        200 -> 403  status 403
enforced    GET /api/users/alice  alice  anonymous  200 -> 401  status 401
enforced    GET /api/users/bob    bob    alice      200 -> 403  status 403
enforced    GET /api/users/bob    bob    anonymous  200 -> 401  status 401

vulnerable: 2  review: 0  no-baseline: 0  enforced: 6
```

Authentication works: anonymous requests get `401`. Authorization doesn't: Bob can read Alice's order.
Restart the API with `--fixed`, which adds an ownership check, and every row becomes `enforced`.

## Configuration

```yaml
base_url: https://api.example.test

identities:
  alice:
    headers:
      Authorization: Bearer ${ALICE_TOKEN}   # read from the environment
  bob:
    cookies:
      session: ${BOB_SESSION}
  anonymous: {}

ignore_fields: [served_at, request_id]
similarity_threshold: 0.9   # optional, default 0.9

endpoints:
  - method: GET
    path: /api/orders/{id}
    objects:
      - { id: 1001, owner: alice, marker: "alice@example.test" }   # optional
      - { id: 1002, owner: bob, markers: ["${BOB_EMAIL}", "ORD-1002"] }
```

Use `${VAR}` references so tokens never get committed; they work in object IDs and markers too.
Each identity's cookies are sent with its own requests only; identities never share a cookie jar.

### GraphQL

A GraphQL API has one URL, so the object is chosen by the query's variables instead of the path.
Give the endpoint's path under `graphql:`, the query, and where the object ID goes:

```yaml
endpoints:
  - graphql: /graphql
    query: "query Account($id: Int!) { account(id: $id) { number balance } }"
    variables: { id: "{id:int}" }        # {id} sends text, {id:int} sends a number
    objects:
      - { id: "${ALICE_ACCOUNT_ID}", owner: alice }

  - graphql: /graphql
    query: "query Profile($u: String!) { user(username: $u) { accounts { number balance } } }"
    variables: { u: "{id}" }
    objects:
      - { id: alice, owner: alice, marker: "${ALICE_ACCOUNT_NUMBER}" }
```

Each request is a `POST` with a JSON body. GraphQL servers usually answer `200` even when they refuse,
so bola-probe looks inside the body: a response whose `data` has no values at all (`{"account": null}`,
or `null` with an `errors` list) counts as **enforced**, and the first error message becomes the reason.
Only `data` is compared with the owner's response, so `extensions` such as query cost don't matter.

Test every path to an object, not just the obvious one. Against
[Ledgerline](https://github.com/kazeemabubakri20255-prog/ledgerline)'s vulnerable mode, with the config in
[`examples/ledgerline-graphql.yaml`](examples/ledgerline-graphql.yaml), the direct query is safe and the
nested one isn't (real output):

```text
VERDICT     REQUEST                       OWNER  AS   STATUS      WHY
vulnerable  POST /graphql Profile(alice)  alice  bob  200 -> 200  marker '0100000004' in response
enforced    POST /graphql Account(4)      alice  bob  200 -> 200  GraphQL data is null
```

Queries are read-only, so they run by default. A `mutation` or `subscription` is refused unless you pass
`--allow-unsafe-methods`, as with REST write methods.

## Options

| Flag | Default | |
|---|---|---|
| `--json FILE` | | Also write findings as JSON. Use `-` to print only JSON |
| `--sarif FILE` | | Also write vulnerable and review findings as SARIF 2.1.0 |
| `--drafts DIR` | | Write a Markdown report draft for each vulnerable finding |
| `--delay SECONDS` | `0.2` | Pause between requests |
| `--timeout SECONDS` | `10` | Per-request timeout |
| `--fail-on {vulnerable,review,never}` | `vulnerable` | Which verdicts make the exit status `1` |
| `--allow-unsafe-methods` | off | Allow methods other than GET/HEAD/OPTIONS |

Exit status: `0` no failing findings, `1` failing findings, `2` configuration or connection error.
That makes it usable as a CI check against a staging API.

## Report drafts

`--drafts DIR` writes one Markdown file per vulnerable finding, laid out the way bug bounty and
pentest reports usually are: summary, steps to reproduce (with `curl` commands), evidence, impact,
remediation, severity and references.

A draft is where a report starts, not a report you can send:

- It says at the top that it is a draft, and leaves **severity unset** for you to assess.
- Credentials never appear. The `curl` commands use placeholders such as `<BOB_AUTHORIZATION>`, and
  any token or cookie from your config that the API echoes back is replaced with `[REDACTED]`.
- The evidence section quotes the start of the leaked response, which can contain another user's
  data. Redact it before you share anything. `drafts/` is in `.gitignore` so drafts aren't committed
  by accident.
- The impact section asks questions instead of guessing: what the object holds, how IDs can be
  learned, how many users are affected.

Before submitting to a program, reproduce the issue by hand and check that the target and the test
are within its scope and rules.

## GitHub code scanning

`--sarif` writes vulnerable findings as `BOLA001` errors and review findings as `BOLA002` warnings.
The API isn't in your repository, so each result points at the line of the scan config that defines
the object. Upload it from a workflow that scans a staging API:

```yaml
- run: bola-probe scans/staging.yaml --sarif bola.sarif --fail-on never
  env:
    ALICE_TOKEN: ${{ secrets.STAGING_ALICE_TOKEN }}
    BOB_TOKEN: ${{ secrets.STAGING_BOB_TOKEN }}
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: bola.sarif
```

Pass the config path relative to the repository root so the alerts link to the right file.

## Design decisions

- **Read-only by default.** `POST`, `PUT`, `PATCH` and `DELETE` can change or destroy other users' data.
  A config that uses them is rejected unless you pass `--allow-unsafe-methods`.
- **Redirects are not followed.** A `302` to a login page is a refusal, not a leak.
- **Non-2xx means enforced.** It does not mean the endpoint is secure. A `500` can hide other problems,
  and the tool only reports what it observed.
- **A marker missing from the owner's own response is `no-baseline`.** Otherwise a typo in the
  marker would silently turn every leak into `review`.
- **Inside a GraphQL 200, no data is a refusal.** If nothing in `data` has a value, the server said no,
  whatever the status code.
- **A marker never overrides a refusal.** A `403` that echoes the requested resource back is still a `403`.
- **`review` exists on purpose.** Many APIs answer forbidden requests with `200` and an error body.
  Calling those `vulnerable` would create false positives; calling them `enforced` would hide partial leaks.

## Limitations

- It tests only the objects and identities you list. It doesn't discover endpoints or guess IDs, and for
  GraphQL it doesn't read the schema: list each query path you want tested.
- It compares response bodies, not side effects. For write methods, check the server state yourself.
- Similarity is textual (`difflib`). Without a marker, a response that returns the same object in a
  different shape may land in `review` rather than `vulnerable`.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest
```

CI runs lint and the test suite on Python 3.10–3.13. It also runs an end-to-end job that starts the
demo API in both modes and checks the exit codes.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability in the tool itself.

## License

MIT
