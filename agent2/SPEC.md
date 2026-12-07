# Agent, version 2 : what it must do

Purpose : apply the solution document's policy on an endpoint and keep its tunnels right. It closes the gaps in findings 4.1, 4.2, 4.4 and 4.5.

The code is written in three files. `test_policy.py` and `test_plan.py` say exactly what each function must do. Run them with `python3 -m unittest -v` from this folder. Only the Python standard library and the official `vici` package may be used. The package is unpacked in `vendor/`, so the endpoints need nothing installed. `ext_auth.py` is the policy check already running on the nodes; the agent reuses its `decide`, `parse_rules` and `group_map`.

## policy.py : read and check signed policy files

| Function | What it does |
|---|---|
| `canonical(obj)` | The bytes that are signed : the object without its `signature` key, as JSON with sorted keys and no spaces (`separators=(",", ":")`) |
| `verify_signature(obj, pubkey_path)` | True only if `obj["signature"]["value"]` (`"b64:"` plus base64 of an ECDSA P-384 DER signature, SHA-384) matches `canonical(obj)` for that public key. Use the `openssl dgst -sha384 -verify` command. Any problem (no signature, bad base64, wrong key, changed content) gives False, never an exception. |
| `parse_tenant(obj, now)` | The set of denied identities that are still live (`until` later than `now`, a Unix time). Takes the identity from `ike_identity`. A deny entry with no identity is an error (`PolicyError`). |
| `parse_endpoint(obj)` | A dict with `allow_only` (set of identities, from rules whose action is `allow_only`, the `endpoint:` prefix removed), `rules` (list of text lines such as `deny group:CORP-IT group:SCADA`, from rules whose action is `deny`) and `groups` (the file's `groups` map, identity to list of groups). `None` (the endpoint has no file, a 404) gives empty values. An unknown action is a `PolicyError`. |
| `build_local(denied, endpoint)` | One dict : `deny`, `allow_only`, `rules`, `groups` |
| `render_files(local)` | A dict of file name to text, in the formats `ext_auth.py` reads : `peers.deny`, `peers.allow-only`, `policy.rules`, `groups.map` |
| `apply_policy(tenant, endpoint, pubkey, state, now)` | Checks both signatures and that neither file's `policy_version` is older than the one in `state`. Returns `(local, new_state)`. Raises `PolicyError` and changes nothing if anything is wrong. `state` is `{"tenant_version": n, "endpoint_version": n}`. |
| `backoff(n)` | Seconds to wait before retry number n : 1, 2, 4, ... never more than 60 |

## plan.py : decide which tunnels to close

`plan(sessions, local_id, local, now, own_cert_not_after=None)` returns a list of `("terminate", unique_id, reason)`, sorted by `unique_id`, at most one per session.

A session is a dict : `unique_id`, `state`, `local_id`, `remote_id`, `initiator` (True if this endpoint started it), `established_s`, and optionally `peer_cert_not_after`. Only `ESTABLISHED` sessions are looked at. A session gets one action, with this priority :

1. **Denied by policy** : `ext_auth.decide` says no. The reason starts with `denied :` and includes the policy reason.
2. **Certificate expired** : `own_cert_not_after` has passed (every session), or the session's `peer_cert_not_after` has passed. The reason starts with `own certificate expired` or `peer certificate expired`.
3. **Duplicate** : more than one session for the same pair. The one started by the endpoint with the lower identity (text order) is kept. If more than one was started by it, the newest (smallest `established_s`) is kept. If none was started by it, the newest is kept. The others get a reason starting with `duplicate`. Both endpoints must reach the same decision.

## agent.py : the loop (unit tests use the real EPM code and a fake strongSwan socket; also tested live, see `evidence/`)

Every poll interval : fetch the two files (with `If-None-Match`, a 304 means no change, a 404 on the endpoint file means no rules), `apply_policy`, write the files in `/etc/onedome` (write to a temporary name, then rename), then read the sessions from VICI, call `plan`, and terminate what it says. Failures are logged and the previous good policy stays in force. Closing a tunnel is `terminate` with the session's `unique_id`.
