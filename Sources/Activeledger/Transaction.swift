import Foundation

/// A transaction envelope: the `$tx` body, its `$sigs`, and `$selfsign`.
///
/// Signatures cover `canonicalJSON(tx)` and nothing else - not the envelope.
/// `tx` must be a `.object`, and its member order is what gets signed, because
/// the ledger does not sort keys - except that keys that are array indexes
/// (`"0"`, `"2"`, `"10"`, ...) are written first, in ascending numeric order,
/// as JavaScript writes them; see ``canonicalJSON(_:)``. Build it once and
/// sign it; if you edit it after signing, sign it again.
public final class Transaction {
    /// The `$tx` body (a `.object`).
    public var tx: JSONValue
    /// Signatures, keyed by signer (identity stream id, or the `$i` label for
    /// a self-signed transaction). Insertion order preserved.
    public private(set) var sigs: [(String, String)]
    /// Whether this is a self-signed transaction.
    public var selfsign: Bool?
    /// `$territoriality`: the node that must write first. It is on the
    /// envelope, not in `tx`, so it is not signed. The node refuses it
    /// together with `$tx.$leader`.
    public var territoriality: String?

    public init(tx: JSONValue, sigs: [(String, String)] = [], selfsign: Bool? = nil,
                territoriality: String? = nil) {
        self.tx = tx
        self.sigs = sigs
        self.selfsign = selfsign
        self.territoriality = territoriality
    }

    /// Set (or replace) a signature for `signer`.
    public func setSignature(_ signature: String, for signer: String) {
        if let i = sigs.firstIndex(where: { $0.0 == signer }) {
            sigs[i] = (signer, signature)
        } else {
            sigs.append((signer, signature))
        }
    }

    /// The exact string that is signed - the fastest way to diagnose a 1220
    /// "Signature Incorrect".
    public var signedString: String { (try? canonicalJSON(tx)) ?? "" }

    /// The envelope as a JSON value, in the ledger's field order.
    public func toJSONValue() -> JSONValue {
        var members: [(String, JSONValue)] = []
        if let selfsign { members.append(("$selfsign", .bool(selfsign))) }
        members.append(("$sigs", .object(sigs.map { ($0.0, .string($0.1)) })))
        members.append(("$tx", tx))
        if let territoriality, !territoriality.isEmpty {
            members.append(("$territoriality", .string(territoriality)))
        }
        return .object(members)
    }
}

/// Builds, signs and sends transactions.
public struct TransactionHandler {
    private let crypto: CryptoProvider

    public init(crypto: CryptoProvider = DefaultCryptoProvider()) {
        self.crypto = crypto
    }

    /// The onboarding transaction for `key`, self-signed.
    ///
    /// `$selfsign` is true and `$sigs` is keyed by the `$i` label (the key
    /// name), not a stream id - there is no stream yet - and `type` is always
    /// present (the ledger defaults a missing type to rsa).
    public func buildOnboardKeyTx(_ key: Key, contract: String = "onboard",
                                  namespace: String = "default") throws -> Transaction {
        try requireContract(contract)
        let tx = Transaction(
            tx: .object([
                ("$contract", .string(contract)),
                ("$i", .object([
                    (key.name, .object([
                        ("publicKey", .string(key.key.publicKey)),
                        ("type", .string(key.type.wire)),
                    ])),
                ])),
                ("$namespace", .string(namespace)),
            ]),
            selfsign: true)
        return try signTransaction(tx, key: key, selfSignLabel: key.name)
    }

    /// A transaction with one labelled input, signed by `key` (which must be
    /// onboarded). With `selfsign`, the input also carries the key's
    /// `publicKey` and `type`, and `$sigs` is keyed by `inputLabel`.
    ///
    /// `expire` sets `$tx.$expire`: after it, nodes refuse the transaction,
    /// and a repeat of the same signed transaction is refused with
    /// `Transaction Exists` instead of running twice. Set it on anything you
    /// might retry. It is written as ISO 8601 UTC with milliseconds, the form
    /// JavaScript's `toISOString` gives.
    ///
    /// `leader` sets `$tx.$leader: true`, asking the node that owns the
    /// stream to commit on its own vote. It only applies when the streams
    /// written belong to one node and the contract accepts it. Both are
    /// signed.
    ///
    /// `territoriality` sets `$territoriality` on the envelope (not signed).
    /// The node refuses it together with `leader`, so this throws when both
    /// are given. An empty string counts as not set and is not sent, as the
    /// node treats it.
    ///
    /// Throws when `contract` is empty, or a `$stream` in `inputData` or in
    /// an `outputs` entry is not a string.
    public func labelledTransaction(
        key: Key, namespace: String, contract: String, inputLabel: String, stream: String,
        inputData: JSONValue = .object([]), entry: String? = nil,
        outputs: JSONValue? = nil, readonly: JSONValue? = nil, selfsign: Bool = false,
        expire: Date? = nil, leader: Bool = false, territoriality: String? = nil
    ) throws -> Transaction {
        guard key.identity != nil else {
            throw ActiveledgerError.invalidArgument("Key must have an identity - onboard it first.")
        }
        try requireContract(contract)
        // The node tests $territoriality for truthiness, so an empty string
        // is not territorial and does not conflict with leader.
        if leader && !(territoriality ?? "").isEmpty {
            throw ActiveledgerError.invalidArgument(
                "leader mode and territoriality cannot be combined; the node refuses both")
        }
        guard case .object(let inputPairs) = inputData else {
            throw ActiveledgerError.invalidArgument("inputData must be a JSON object")
        }
        try requireStringStream(inputPairs, "$i \"\(inputLabel)\"")
        if case .object(let entries)? = outputs {
            for case (let label, .object(let members)) in entries {
                try requireStringStream(members, "$o \"\(label)\"")
            }
        }
        var input = inputPairs
        input.append(("$stream", .string(stream)))
        if selfsign {
            input.append(("publicKey", .string(key.key.publicKey)))
            input.append(("type", .string(key.type.wire)))
        }
        var body: [(String, JSONValue)] = [
            ("$contract", .string(contract)),
            ("$i", .object([(inputLabel, .object(input))])),
            ("$namespace", .string(namespace)),
        ]
        if let entry { body.append(("$entry", .string(entry))) }
        if let outputs { body.append(("$o", outputs)) }
        if let readonly { body.append(("$r", readonly)) }
        if let expire { body.append(("$expire", .string(isoMillis(expire)))) }
        if leader { body.append(("$leader", .bool(true))) }

        let tx = Transaction(tx: .object(body), selfsign: selfsign ? true : nil,
                             territoriality: territoriality)
        return try signTransaction(tx, key: key, selfSignLabel: selfsign ? inputLabel : nil)
    }

    /// Sign `tx` with `key` and add the signature to `$sigs`. Keyed by
    /// `selfSignLabel` if given, otherwise the identity, otherwise the name.
    @discardableResult
    public func signTransaction(_ tx: Transaction, key: Key, selfSignLabel: String? = nil) throws
        -> Transaction {
        let identifier = selfSignLabel ?? key.identity ?? key.name
        let signed = try canonicalJSON(tx.tx)
        let sig = try crypto.sign(signed, privateKey: key.key.privateKey, type: key.type)
        tx.setSignature(sig, for: identifier)
        return tx
    }

    /// Sign an arbitrary string with `key`, returning the base64 signature.
    public func signString(_ data: String, key: Key) throws -> String {
        try crypto.sign(data, privateKey: key.key.privateKey, type: key.type)
    }

    /// Send `tx` over `connection`.
    public func sendTransaction(_ tx: Transaction, connection: Connection) async throws
        -> LedgerResponse {
        try await connection.sendTransaction(tx)
    }
}

private func requireContract(_ contract: String) throws {
    guard !contract.isEmpty else {
        throw ActiveledgerError.invalidArgument("contract must not be empty")
    }
}

private func requireStringStream(_ members: [(String, JSONValue)], _ owner: String) throws {
    for (name, value) in members where name == "$stream" {
        guard case .string = value else {
            throw ActiveledgerError.invalidArgument("\(owner): $stream must be a string")
        }
    }
}

/// `date` as ISO 8601 UTC with milliseconds, as JavaScript's `toISOString`
/// writes it: `2027-01-02T03:05:06.007Z`.
/// Milliseconds are truncated, as a JavaScript `Date` holds whole ones.
func isoMillis(_ date: Date) -> String {
    let ms = Int64((date.timeIntervalSince1970 * 1000).rounded(.down))
    let seconds = ms >= 0 ? ms / 1000 : (ms - 999) / 1000
    let fraction = ms - seconds * 1000
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime]
    formatter.timeZone = TimeZone(identifier: "UTC")
    let whole = formatter.string(from: Date(timeIntervalSince1970: Double(seconds)))
    let pad = fraction < 10 ? "00" : fraction < 100 ? "0" : ""
    return String(whole.dropLast()) + "." + pad + String(fraction) + "Z"
}
