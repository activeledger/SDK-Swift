<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/activeledger/activeledger/master/docs/assets/Asset-23-dark.png">
  <img src="https://raw.githubusercontent.com/activeledger/activeledger/master/docs/assets/Asset-23.png" alt="Activeledger" width="300"/>
</picture>

[![licence](https://img.shields.io/badge/licence-MIT-blue)](https://github.com/activeledger/SDK-Swift/blob/main/LICENSE)

# Activeledger SDK for Swift

**Documentation:** [SDK guide](https://activeledger.github.io/activeledger/sdks/swift/) | [All SDKs](https://activeledger.github.io/activeledger/sdks/) | [Activeledger guide](https://activeledger.github.io/activeledger/)

Swift and iOS SDK for [Activeledger](https://github.com/activeledger/activeledger),
with post-quantum identity support.

A port of the [JavaScript SDK](https://github.com/activeledger/SDK-JS): the
same handlers (`KeyHandler`, `TransactionHandler`, `PayloadHandler`,
`Connection`), the same key file format, and byte-for-byte the same
signatures, checked against the JavaScript SDK's cross-language vectors.

Requires Swift 5.9+ and one of: iOS 15, macOS 12, tvOS 15, watchOS 8, or Linux.

---

## Install

Swift Package Manager - add the dependency to `Package.swift`:

```swift
.package(url: "https://github.com/activeledger/SDK-Swift.git", from: "1.1.0")
```

and the product to your target:

```swift
.product(name: "Activeledger", package: "SDK-Swift")
```

For Falcon-512 as well, add the add-on product (it brings the native Falcon
code):

```swift
.product(name: "ActiveledgerFalcon", package: "SDK-Swift")
```

In Xcode: **File → Add Package Dependencies…** and paste the repository URL.

On Apple platforms the SDK uses `URLSession`. On Linux it uses
[AsyncHTTPClient](https://github.com/swift-server/async-http-client) instead,
because swift-corelibs-foundation's `URLSession` cannot reliably POST a request
body there - so a Linux build additionally pulls in swift-nio. Apple builds do
not compile or link it.

## Quick start

```swift
import Activeledger

let ledger = try Activeledger("http://localhost:5260")

let key = try ledger.generateKey("identity")
try await ledger.onboard(key)
print(key.identity!)   // the new identity's stream id
```

The `Activeledger` value wires up the four handlers - `keys`, `transactions`,
`payloads` and `connection` - and exposes shorthands for the common calls.
Anything the shorthands do not cover is a handler call away.

---

## Key types

| Key type | Wire string | Public | Private | Signature | Encoding |
|---|---|---|---|---|---|
| secp256k1 | `secp256k1` | 33 or 65 | 32 | ~70-72, variable DER | `0x` hex |
| ML-DSA-65 | `ml-dsa-65` | 1952 | 4032 | 3309 | base64 |
| Falcon-512 | `falcon-512` | 897 | 1281 | 649-662, variable | base64 |
| RSA (legacy) | `rsa` | PEM | PEM | 256 for 2048-bit | PEM |

Use **secp256k1** unless the identity must outlive a cryptographically
relevant quantum computer. Measured from this SDK over 300 generated keys per
type: a secp256k1 signature is 70-71 bytes (DER) and an uncompressed public key
65 bytes; an ML-DSA-65 signature is 3309 bytes and its public key 1952 bytes.
Every byte is stored on the ledger permanently and replicated to every node.
Between the post-quantum schemes, **Falcon-512** signatures are
about a fifth the size of ML-DSA-65's; ML-DSA-65 is the finalised standard.

```swift
let keys = KeyHandler()

let ec = try keys.generateKey("me")                        // secp256k1, uncompressed
let ec33 = try keys.generateKey("me", compressed: true)    // 33-byte public key

ec.key.publicKey    // "0x04a1b2..." - give this to the ledger
ec.key.privateKey   // keep this
```

- **secp256k1 keys are `0x`-prefixed hex; post-quantum keys are base64** of
  the raw algorithm bytes. The prefix is required, not tolerated.
- **secp256k1 signing is RFC 6979 deterministic and low-S**, so its signatures
  are byte-identical to `@noble/curves` for the same key and message.
  **Verification accepts high-S**, because the ledger verifies through
  OpenSSL and produces high-S freely.
- **RSA** keys (a network's contract deployer, say) sign and verify from PEM.
  They cannot be generated. secp256k1 keys exported as PEM by older SDKs work
  too.
- `KeyType.fromWire` parses `bitcoin` and `ethereum` as secp256k1, because
  the ledger routes them to identical verification. They are never emitted.

### Post-quantum

Both schemes are backed by the vendored [PQClean](https://github.com/PQClean/PQClean)
`clean` implementations — the same code liboqs wraps — so keys and signatures
are byte-identical to the JavaScript and Dart SDKs, checked against the
cross-language vectors. **ML-DSA-65 is built into the core** and always
available. **Falcon-512 is the `ActiveledgerFalcon` add-on**, because it
carries native code; enable it once at startup:

```swift
import Activeledger
import ActiveledgerFalcon

ActiveledgerFalcon.enable()   // once, at startup
let key = try keys.generateKey("me", type: .preferredPostQuantum)  // Falcon-512
```

`KeyType.preferredPostQuantum` resolves to Falcon-512 once the add-on is
enabled and ML-DSA-65 otherwise, so the same code runs either way. Key
generation is deterministic from the derived seed (ML-DSA reads a 32-byte ξ,
Falcon a 48-byte seed expanded with SHAKE-256), which is what makes one
recovery phrase reproduce the same post-quantum identity in every SDK.
**Requires Activeledger 4.7.0+** on the network side.

---

## Seeds and recovery phrases

```swift
let keys = KeyHandler()

let key = try keys.generateBip39Key("me")
print(key.phrase!)                                        // 12 words - store them

let same = try keys.restoreBip39Key("me", phrase: key.phrase!)
let withPass = try keys.restoreBip39Key("me", phrase: key.phrase!, passphrase: "extra words")

let fromSeed = try keys.generateKeyFromSeed("me", seed: [UInt8](repeating: 7, count: 32))   // 32 bytes; falcon-512 takes 48
```

The same seed gives the same identity in **every** Activeledger SDK, which
makes a seed the portable private-key format. One phrase can back a
secp256k1, an ml-dsa-65 and a falcon-512 identity at once, each derived
independently:

| Type | Seed from the BIP-39 seed `S` |
|---|---|
| `secp256k1` | `HMAC-SHA512("Bitcoin seed", S)[0..32]` |
| `ml-dsa-65` | `HKDF-SHA512(S, salt="", info="activeledger-seed-v1:ml-dsa-65", 32)` |
| `falcon-512` | `HKDF-SHA512(S, salt="", info="activeledger-seed-v1:falcon-512", 48)` |

`Recovery` exposes each step - `validate`, `toSeed`, `deriveSeed`,
`deriveBip32MasterKey`, `generateMnemonic` - so you can see which one differs
when a recovered identity is not the expected one.

- A seed of the wrong length is **refused, not padded**: a padded seed is a
  different identity, not a malformed one.
- For secp256k1 the seed **is** the private scalar, so a seed of zero or at or
  above the curve order is refused rather than reduced mod *n*.
- Phrases are validated, wordlist **and** checksum. A mistyped phrase that is
  not checked derives a valid key for an identity nobody owns. Pass
  `validate: false` only to derive from a string that is not a mnemonic.
- `legacy: true` recovers a phrase made by the old `@activeledger/sdk-bip39`
  package (SHA256 of the phrase). Recovery only, never for new keys.

---

## Transactions

```swift
let transactions = TransactionHandler()

let tx = try transactions.labelledTransaction(
    key: key,                         // must be onboarded
    namespace: "mynamespace",
    contract: "mycontract",
    inputLabel: "input",
    stream: key.identity!,
    inputData: .object([("message", .string("hello"))]),
    entry: "update",                  // optional $entry
    outputs: .object([("target-stream", .object([("amount", .integer(10))]))]),
    expire: Date().addingTimeInterval(300), // optional $expire
    leader: true)                     // optional $leader

let response = try await ledger.send(tx)
if !response.committed { throw ActiveledgerError.ledger(response.errors.joined(separator: "; ")) }

response.created     // streams created
response.responses   // returnToRemote values
```

For any other shape - several inputs, several signers - build the `$tx`
yourself and sign it once per key. The `$tx` body is an ordered `JSONValue`,
because the ledger does not sort keys and signatures cover the exact bytes:

```swift
let tx = Transaction(tx: .object([
    ("$namespace", .string("ns")),
    ("$contract", .string("c")),
    ("$i", .object([(alice.identity!, .object([])), (bob.identity!, .object([]))])),
]))
try transactions.signTransaction(tx, key: alice)
try transactions.signTransaction(tx, key: bob)
```

`$sigs` is keyed by identity, or by the `$i` label for a self-signed
transaction, which is what the ledger looks up.

`expire` sets `$tx.$expire`. After that time nodes refuse the transaction, and
a repeat of the same signed transaction is refused with `Transaction Exists`
instead of running twice, so set it on anything you might retry. `leader: true`
sets `$tx.$leader`, asking the node that owns the stream to commit on its own
vote; it only applies when the streams written belong to one node. Both are
signed. `territoriality: "<node>"` sets `$territoriality` on the envelope (not
signed); the node refuses it together with `$leader`, so
`labelledTransaction` does too. If you build the `$tx` yourself, write
`$expire` as an ISO 8601 UTC string such as `2027-01-02T03:04:05.000Z` and set
`Transaction.territoriality` directly.

### Reading state

A contract can read streams for you: name them in `readonly` (`$r`) and have
the contract return values with `returnToRemote`; they arrive in
`response.responses`.

A node also serves reads on its API port: `POST /a/stream` returns stream
state, `<id>:stream` metadata and `<umid>:umid` transactions by id, and
`GET /a/status` reports the node. This SDK has no methods for them yet; see
the [API guide](https://github.com/activeledger/activeledger/blob/master/docs/guide/api.md).
The node's storage service itself listens only on the node's own host.

---

## Signing payloads

```swift
let payloads = PayloadHandler()

let order: JSONValue = .object([("pair", .string("VNR/USDT")), ("side", .string("sell"))])
let signature = try payloads.sign(order, key: key)
payloads.verify(order, signature: signature, publicKey: key.publicKey, type: .secp256k1)   // Bool
```

`payloads.canonical(order)` is the exact string signed. It is key-order
sensitive, so persist it alongside the signature and verify that.

## Key files

```swift
try keys.exportKey(key, to: "keys", createDir: true)     // keys/<name>.json
let loaded = try keys.importKey("keys/identity.json")
```

The format is the JavaScript SDK's, so key files move between the two.
`importKey` refuses a secp256k1 or ML-DSA key whose public half is not a valid
point or does not belong to its private half.

The file holds the private key, so it is written with mode 0600 (owner only).
An existing file is kept unless you pass `overwrite: true`, which puts a new
file in its place and needs permission to create files in the folder. The file
name must not contain `/` or `\`, or be `.` or
`..`; pass `name` to use one that differs from the key's name. Printing a
`KeyMaterial` shows the public key only.

## Signing elsewhere

Every handler takes a `CryptoProvider`. Implement one to sign in the Secure
Enclave or an HSM, or register a custom `PostQuantumScheme` with
`PostQuantum.register`.

---

## Things that will bite you

**Always send the key type.** The ledger defaults a missing `type` to `rsa`.
This SDK always sends it; if you hand-build an envelope, do the same.

**A rejected transaction is HTTP 200.** Check `response.committed`, never the
status code. A reply counts as committed only if it is a JSON object with a
`$summary` object whose `errors` are absent or empty; a `{}` reply, or one
without `$summary`, is not committed and reports an error. A reply body may be
up to 32 MB. On Linux a request times out after 30 seconds. On Apple platforms
the timeouts of the `URLSession` apply, 60 seconds without data by default;
pass a configured `session` to `Connection` to change them.

**Errors are unhelpful by design.** A wrong type string, a wrong-length key or
signed bytes differing by one escape all come back as **1220 "Signature
Incorrect"**. This SDK validates key lengths and type strings up front so
these fail locally with a message naming the problem.

**Signatures cover `$tx` only**, not the envelope. `tx.signedString` is exactly
what was signed, which is the fastest way to diagnose a 1220.

## Canonical JSON

Signatures cover the exact bytes of JavaScript's `JSON.stringify($tx)`. Swift's
`JSONEncoder` differs from it - key order, number formatting (`1.0` versus
`1`, `1e20` versus `100000000000000000000`) - so `canonicalJSON` reproduces
`JSON.stringify` exactly, using the ordered `JSONValue` type. It is checked
against the cross-language number vectors, and it refuses `NaN`, infinities and
integers a JavaScript number cannot hold, rather than signing something you
did not write.

Key order follows JavaScript too. A `JSONValue.object` keeps its members in
the order given (it is an array of pairs, and a dictionary literal keeps
source order), but keys that are array indexes (`"0"`, `"2"`, `"10"`, up to
`"4294967294"`) are written first, in ascending numeric order, so
`["b": 1, "2": 2]` is signed as `{"2":2,"b":1}`. The node re-stringifies the
`$tx` it parsed, so any other order is refused as 1220. Do not build a
`JSONValue.object` from a Swift `Dictionary`: it has no order. A key that
appears twice in one object is refused, since `JSON.stringify` cannot write
it. Checked
against the cross-language key-order vectors.

---

## Runnable example

`Sources/Example` is a small end-to-end program - connect, generate a key,
onboard, send a transaction - that compiles as part of the package, so it can
never drift from the API:

```bash
swift run Example                                   # secp256k1, default node
swift run Example http://127.0.0.1:5510             # a URL your node prints
swift run Example http://127.0.0.1:5510 falcon-512  # a post-quantum identity
```

It needs a running node; if it can't reach one it prints how to start a local
Activeledger network (`npm run test:network:serve`).

## Testing

```bash
swift test        # or: make test
```

The unit tests run against the cross-language vectors under `vectors/`, the
same fixtures the JavaScript and Dart SDKs use.

### Live network

`LiveNetworkTests` runs the full lifecycle - onboard, stream-keyed and labelled
transactions, a rejected tamper, and phrase recovery - against real nodes, for
each key type. It skips unless `AL_NODES` is set, so `swift test` works with no
ledger. Start the four-node network from an `activeledger` checkout with
`npm run test:network:serve`, then, with the URLs it prints:

```bash
make test-live AL_NODES=http://localhost:5510 AL_STORAGE=http://localhost:5509
# or, without make:
AL_NODES=http://localhost:5510 AL_STORAGE=http://localhost:5509 \
  swift test --filter LiveNetworkTests
```

`AL_STORAGE` is optional; when set, the tests also confirm the ledger stored
each identity's type and public key byte-for-byte.

## Licence

MIT
