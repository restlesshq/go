<a href="https://restless.ai">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/restless-init-dark.svg">
    <img width="100%" src="docs/restless-init.svg" alt="Restless">
  </picture>
</a>

Run in your codebase to get started:

```sh
npx restless init
```

This scans your project, figures out your framework, generates an OpenAPI spec, and automatically wires the SDK into your server.

# restless-sdk-go

Capture your API traffic and send it to [Restless](https://restless.ai).

Wraps any `net/http` handler, so it works with the standard library, chi,
gorilla/mux, Echo and Gin. Go 1.23+. **No dependencies.**

## Manual installation

If you'd rather wire it up by hand:

```sh
go get github.com/restlesshq/go
```

## Use

```go
import restless "github.com/restlesshq/go"

client := restless.MustNew(os.Getenv("RESTLESS_KEY"))

client.Setup(func(r *restless.RequestInfo) restless.SetupResult {
    return restless.SetupResult{
        APIKey: restless.Mask(r.Header("Authorization")),
        Owner: &restless.Owner{
            // Permanent and immutable. A workspace id or database primary
            // key, never an API key, email, or anything else that rotates:
            // the dashboard pins a project's whole log history to this.
            ID: workspaceIDFor(r.Request),
            // Runs once per owner id, then caches. Put the expensive lookup
            // here, not in the fields above.
            Enrich: func(id string) restless.OwnerDetails {
                ws := db.Workspace(id)
                return restless.OwnerDetails{"label": ws.Name, "email": ws.AdminEmails}
            },
        },
    }
})

http.ListenAndServe(":8080", client.Middleware()(mux))
```

### Route patterns

The middleware reads `http.Request.Pattern` automatically, so a Go 1.23+
`ServeMux` needs no extra wiring. For another router, pass a resolver:

```go
// chi
client.Middleware(func(r *http.Request) string {
    return chi.RouteContext(r.Context()).RoutePattern()
})
```

Route patterns matter more than they look: without one, every `/pets/1`,
`/pets/2` is its own group, and a 404 on a missing *record* cannot be told
apart from a 404 on an endpoint that does not exist.

## What you get

- **Lazy owner enrichment.** `Enrich` runs on the first request from each
  owner id and then caches, so a hundred requests from one workspace do not
  mean a hundred database lookups.
- **Safe by default.** `Authorization`, `Cookie`, `password`, `token`, `ssn`
  and friends are redacted before anything leaves your process. Bodies with
  nothing to redact are passed through untouched, so your payloads are not
  reserialized on the way out and large integers keep their precision.
- **Error triage.** Every response gets an `x-log-url` header pointing at
  the captured log, an `x-debug` header with the
  `npx restless debug <id>` command, and an `x-api-feedback` header with
  the `npx restless feedback <id>` command for filing feedback about that
  exact request. 4xx/5xx responses
  also get a `debug` block in the JSON body. Browser callers can only read
  these headers if your API lists them in `Access-Control-Expose-Headers`.
  If someone attaches a "next steps" message to an error in the dashboard,
  the SDK injects it as
  `debug.recovery` - read synchronously from an in-process cache, never
  blocking the response on a network call.
- **Panics are captured.** An unhandled panic is logged with its stack (so
  crashes group by the panicking function) and then re-panicked, leaving
  `net/http`'s own handling exactly as it was. The file in that group is cut
  at the last `src/`, `lib/`, `app/`, `api/`, `routes/`, `controllers/` or
  `handlers/` segment, so one source file groups identically on your laptop
  and in a container rooted at `/app`. While panic grouping rolls out, a
  crash also reports the group it used to land in, so a "next steps" message
  you already attached keeps being injected.
- **Blocking.** Return a `Block` from the setup callback to reject a request
  before your handler runs.
- **Sampling.** Send less for noisy endpoints without losing your counts.
  Each endpoint is `SampleOn` (the default), `SampleOff`, `SampleErrors`
  (only status >= 400), or a rate such as `SampleRate(0.1)`: that fraction
  of successful requests is logged in full and the rest without bodies, so
  counts, latency and per-customer usage stay exact. Errors are always
  logged in full, except on a `SampleOff` route.

  ```go
  client := restless.MustNew(os.Getenv("RESTLESS_KEY"),
      restless.WithSampling(restless.Sampling{
          Default: restless.SampleOn,
          Routes: map[string]restless.SamplingMode{
              "GET /health":  restless.SampleOff,
              "GET /status":  restless.SampleErrors,
              "GET /pets":    restless.SampleRate(0.1),
              "* /pets/{id}": restless.SampleRate(0.5),
          },
      }))
  ```

  Keys are a method (or `*` for any) and the route pattern your router
  matched; `{id}` and `:id` are the same. The same `sampling` block can live
  in `.restless/settings.json`, and the code option wins per route. If two
  keys in `Routes` name the same route (`"GET /pets/:id"` and
  `"get /pets/{id}"`), a Go map has no order to settle it, so the key that
  sorts later byte-wise wins; in the settings file the later key wins. A
  request on a `SampleOff` route, or a success on a `SampleErrors` route,
  sends nothing and gets no id or debug headers. An invalid value never fails
  `New`: it falls back to `SampleOn` and says so under `DEBUG=restless`.

## Never breaks your API

Observability must not take down a production request path. Panics in the
setup callback, in `Enrich`, and inside the SDK are all recovered; upload
failures are swallowed (surfaced only under `DEBUG=restless`). Uploads run on
their own goroutine and never block a response. A body over 1 MiB is logged
without its body rather than buffered, and still reaches the client whole.

A slow or overloaded ingest cannot pile up work in your process: at most 4
uploads run at once, each gives up after 10 seconds, and captures wait in a
queue capped at 1000 entries (oldest dropped first). When a slot frees, the
next upload takes up to 100 queued entries, so a backlog drains instead of
being shed. An upload the ingest refuses with `503` or `429` is retried at
most twice, honouring `Retry-After` (capped at 10 seconds), and so is one
that never connected. Anything the ingest may already have stored (other
errors, `502`/`504`, timeouts, a connection dropped mid-upload) is not
retried, because a resend would duplicate it.

## Environment variables

| variable | purpose |
|---|---|
| `RESTLESS_KEY` | Your project API key, if you do not pass one explicitly. |
| `RESTLESS_BASE_URL` | Override the ingest URL (self-hosted or staging). |
| `DEBUG=restless` | Print upload diagnostics to stderr. |

## Conformance

Implements version 1.4.1 of the Restless SDK Contract at level L2, verified
against the shared cross-language conformance vectors. See
[CONFORMANCE.md](./CONFORMANCE.md).

## License
MIT
