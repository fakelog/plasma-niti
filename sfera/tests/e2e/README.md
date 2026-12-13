# Sfera end-to-end contract suite

Drives the production `sfera-broker` binary over a private session bus and
asserts the contract in [docs/api/SFERA.md](../../../docs/api/SFERA.md): the real
wire signatures, the file-descriptor import channel, real cryptographic
signatures, restart persistence, deletion (`Delete`) of one credential with its
key, and the negative paths (wrong password, cancelled import, cross-sender
isolation, denied import/sign/delete authorization).

Nothing is installed. No host bus, user session, keyring or polkit is touched:
the suite starts its own `dbus-daemon` over a socket in a temporary directory,
and every artifact and fixture lives there.

## Command

```sh
sfera/tests/e2e/run-e2e.sh              # build the broker, run, print a JSON report
sfera/tests/e2e/run-e2e.sh --no-build   # reuse sfera/build/sfera-broker
BROKER=/tmp/<private-build>/sfera-broker sfera/tests/e2e/run-e2e.sh --no-build
```

Exit status: `0` every runnable case passed, `1` a case failed, `2` setup
problem. To retain fixtures and logs, set `SFERA_E2E_WORKDIR` to a fresh,
empty private directory under `/tmp`, without symlinks in the path.
Otherwise the runner creates and removes its own directory. `SFERA_BUILD_DIR`
selects an absolute build directory. With `--no-build`, use a broker built
from the audited checkout, under `sfera/` or `/tmp`, not an installed binary.
Use the shell runner rather than invoking `harness/cases.py` directly:
the runner sets the driver's private HOME, XDG search paths and OpenSSL
configuration before Python imports the harness dependencies.

To check interrupted startup without launching the broker or a test bus:

```sh
python3 -B -m unittest discover -s sfera/tests/e2e/harness -p test_process_cleanup.py
```

## Dependencies

| Kind | Needed for |
|:--|:--|
| `g++`, `make`, Qt6 (`Qt6Core`/`Qt6DBus` via `pkg-config`) | building the broker |
| `openssl` + `libssl`/`libcrypto` | broker build; PKCS#12 and EC fixtures; signature verification |
| `libcrypto.so.3` or `libcrypto.so.1.1` visible to the Python process | in-process AES for the Secret Service double, also required with `--no-build` |
| `libsecret-1`, `gio-2.0` | broker build and its real client code |
| `dbus-daemon` 1.16 (provides `ProcessFD` in `GetConnectionCredentials`) | the private bus |
| `python3` with `dbus-python` and `python-gobject` (`Gio`, `GLib`) | the doubles and the cases |

No `pytest`, no `gnome-keyring`, no `kwalletd`, no polkitd and no root are required.

## Coverage lanes

Each case reports the lane it ran in. The two simulated lanes are never
presented as real-provider coverage.

| Lane | What is real | What is simulated |
|:--|:--|:--|
| `simulated-store` | the broker binary, its `libsecret-1` client code, the Secret Service wire protocol, the encrypted session, every OpenSSL operation | the Secret Service implementation and its storage (in-memory dict in the double) |
| `simulated-authorization` | the broker's authorization code, the `CheckAuthorization` wire call, the `unix-process` subject with its pidfd | the authority's policy decision (a table the case sets) |
| `real-provider` | — | **out of scope**: no live Secret Service or personal keyring |
| `real-authorization` | — | **out of scope**: no live polkit authority or authentication agent |

The suite reports both live-service lanes as skipped. The documented library
APIs and public D-Bus contracts define the integration; tests use only isolated
doubles and generated fixtures. A passing run does not confirm compatibility
with a particular keyring or persistence across a logout.

## Deliberate design of the doubles

`harness/secret_service_double.py` implements the session libsecret actually
negotiates: `dh-ietf1024-sha256-aes128-cbc-pkcs7`, RFC 2409 group 2, with the
AES-128 key derived as libsecret does (HKDF-SHA256, 32-byte zero salt, empty
info, over the 128-byte shared secret). The double performs AES through
OpenSSL EVP in its own process; the session key is not a command-line
argument. Plain sessions are refused for private
material, mirroring the production rule that a key never crosses the provider
bus in cleartext. `Dump()` exposes public metadata and lengths only, never a
secret value.

`harness/polkit_authority_double.py` uses GDBus to inspect the file descriptor
list and verify that the broker transports a real pidfd, not just a handle.

`harness/fixtures.py` generates a self-signed RSA identity, a self-signed EC
(P-256) identity and their PKCS#12 containers at run time. Signatures are
verified with `openssl dgst -sha256 -verify` against the public key of the
fixture certificate, independently of the broker.

Three `Delete` outcomes cannot be produced by these doubles, and no case claims
them. Items exist only through `Collection.CreateItem`, which stores the
`credential_id` the broker derives from the DER in the same request and refuses
a second item with the same attributes, so neither an item whose `credential_id`
is the matching SHA-256 of bytes that are not a certificate nor one
`credential_id` addressing two items can be created. `ReadAlias` answers
`default` with the collection and every other alias with `/`, and `SetAlias`
only logs, so the collection boundary (`default` resolving to the `session`
collection) cannot be simulated either. All three would need a new control or
an `Attributes` write on the fake item - new test infrastructure, not an
existing fixture - and the broker's `Failed` results for inconsistent or
ambiguous metadata and for a broken collection boundary stay unverified here.

## Personal broker audit

The broker suite checks `SferaAudit` in its private `broker.log` from byte zero
through the final broker shutdown. The cursor follows the append-only log
across restarts. Each terminal operation must produce exactly one JSON record;
the suite also checks for unexpected records at shutdown. It does not inspect
the host journal or treat unrelated diagnostic lines as audit records.

Each record must match the case's complete expected field set and values:
the operation's polkit action, the actual client connection's unique name,
the caller UID (or `null` before authorization completes), and the terminal
result. Imports must include the canonical UUID returned by `BeginImport`.
Only success may include `credential_id`, and it must match the SHA-256 ID
derived independently from the fixture certificate DER. Duplicate fields,
malformed records and arbitrary additional data are rejected rather than
searching for selected password, key, container, DER/PEM, path or payload
strings. Audit failures do not print record contents.

The suite checks the sequence of authorization requests separately from
outcomes. An allowed check can still end in `InvalidInput`, `AlreadyExists`,
`NotFound` or `Cancelled`. Cancellation before, during and after authorization
distinguishes no request, a held request and an approved request. Denied
operations have no credential ID. Malformed IDs rejected before authorization
and rejected attempts to use another sender's import do not add records.
These are checks against the fixture authority, not real polkit decisions.

## Cases

| Case | Asserts |
|:--|:--|
| GetCapabilities describes the personal provider without accessing it | `a{sv}` identifies the user Secret Service provider, implemented operations and no guarantee of non-extractability; unavailable storage and denied authorization do not prevent discovery |
| import publishes exactly the imported certificate | `FinishImport` returns `sha256:`+SHA-256 of the DER; `List()` returns that DER |
| a successful import leaves one audit record with its operation | the broker's own `SferaAudit` record under the work directory: `action` is the full polkit id, `result` is `Success`, `operation_id` is the id `BeginImport` returned, `credential_id` is the new id, `sender` is the importing connection's unique name, `uid` the caller's; no other fields |
| a denied Delete is audited without an unverified credential id | denial is `Denied` under `ru.medusa.sfera.delete` with the caller UID and unique bus name; a syntactically valid caller-supplied ID is not logged |
| a permitted Sign is audited without the key or the signed data | one `Success` record for `ru.medusa.sfera.sign` with the fixture `credential_id`; no record value carries the password, container or key path, or the signed payload |
| List opens no secret session | `List()` reads metadata only: no `GetSecret`, no session negotiated |
| Sign produces a verifiable RSA SHA-256 signature | detached signature verifies as RSA PKCS#1 v1.5, 256 bytes |
| Sign produces a verifiable ECDSA SHA-256 signature | DER signature verifies |
| wrong password fails with InvalidInput and stores no key | wrong MAC is `InvalidInput`, store stays empty |
| cancelled import stores no key and releases the operation | `Cancel` then `AuthorizeSecret`/`FinishImport` are `NotFound`; audit records an unknown UID before authorization, and an already-open password channel is closed before the cancel reply |
| Cancel settles a pending AuthorizeSecret with Error.Cancelled | with the authority holding its reply, `Cancel` settles the pending call as `Cancelled` |
| cancelling an authorization notifies the authority | `CancelCheckAuthorization` reaches the authority |
| another sender cannot authorize, finish or cancel the operation | operation is bound to its sender; others get `NotFound` |
| import without authorization is denied and stores no key | denial is `Denied`, nothing stored |
| sign without authorization is denied | `Sign` consults its own action and is denied |
| re-import of the same certificate is AlreadyExists and keeps the key | one item remains and still signs |
| unknown credential is NotFound, malformed id is InvalidInput | no store mutation |
| a corrupt container fails with InvalidInput | non-PKCS#12 input, nothing stored |
| an empty password imports a container whose MAC matches | empty UTF-8 password is legal |
| import persists across a broker restart and signs again | `List` and `Sign` work on a restarted broker |
| Busy for a concurrent import; NotFound and InvalidInput for bad input | one operation per sender; purpose is checked |
| authorization subject is unix-process with a usable pidfd | subject kind, uid, and the pidfd resolved from the message fd list |
| Delete removes exactly one certificate with its key | two credentials imported; `Delete` removes the target item only, opens no secret read, leaves the other listed and signing, and the deleted id is `NotFound` |
| a denied Delete leaves the credential visible and signable | `Delete` consults its own action `ru.medusa.sfera.delete` with a pidfd; denial is `Denied`, the store is never touched, `List` and `Sign` still work |
| malformed id is InvalidInput, absent id is NotFound | a malformed id fails before authorization and the store; a well-formed absent id is `NotFound` and removes nothing |
