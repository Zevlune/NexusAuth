# NexusAuth BFF Demo

The private-key JWT and client-secret BFF variants share the implementation under
`Demo.Bff` and are intended for local, disposable demonstration environments.

## Pending login flows

`FlowState` is delegated to the SDK's bounded `IFlowStateStore`. The default
`InMemory` provider uses an expiry index plus a periodic cleanup timer, so a new
login does not scan every active pending flow.

- `FlowState:Capacity` limits simultaneous pending login flows (default `10000`).
- `FlowState:Lifetime` limits how long an unconsumed flow remains valid (default
  `00:10:00`).
- A full store returns HTTP `429` with `{"error":"login_capacity_exceeded"}` and
  does not delete an existing pending flow or issue a state cookie.
- Expired flows are reclaimed before capacity is checked and cannot be completed.

Both BFF variants are covered by `demo/tests/Demo.Bff.Tests`.

## Local logout

`POST /api/auth/logout` remains anonymous so a browser can clear a local session
even when provider validation is unavailable. Because it changes local
authentication state, the request must carry an `Origin` header matching the
configured `Frontend:BaseUrl`; when `Origin` is absent, a matching `Referer` is
accepted. Requests with a missing, malformed, or different source return HTTP
`403` with `{"error":"untrusted_logout_origin"}` and do not delete the session
cookie or revoke provider tokens.

The trusted frontend origin is configured by `Frontend:BaseUrl` in
`appsettings.json` (`http://localhost:5200` for the private-key variant and
`http://localhost:5300` for the client-secret variant).
