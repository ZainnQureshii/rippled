#pragma once

#include <xrpl/basics/Blob.h>
#include <xrpl/basics/Slice.h>
#include <xrpl/basics/UnorderedContainers.h>
#include <xrpl/basics/base64.h>
#include <xrpl/basics/base_uint.h>
#include <xrpl/basics/chrono.h>
#include <xrpl/beast/utility/Journal.h>
#include <xrpl/protocol/KeyAlgorithm.h>
#include <xrpl/protocol/KeyType.h>
#include <xrpl/protocol/PublicKey.h>
#include <xrpl/protocol/SecretKey.h>
#include <xrpl/protocol/UOVKey.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace xrpl {

struct Keylet;
class Rules;
class STLedgerEntry;
class STObject;

/*
    Validator key manifests
    -----------------------

    Suppose the secret keys installed on an XRPL validator are compromised. Not
    only do you have to generate and install new key pairs on each validator,
    EVERY xrpld needs to have its config updated with the new public keys, and
    is vulnerable to forged validation signatures until this is done.  The
    solution is a new layer of indirection: A master secret key under
    restrictive access control is used to sign a "manifest": essentially, a
    certificate including the master public key, an ephemeral public key for
    verifying validations (which will be signed by its secret counterpart), a
    sequence number, and a digital signature.

    The manifest has two serialized forms: one which includes the digital
    signature and one which doesn't.  There is an obvious causal dependency
    relationship between the (latter) form with no signature, the signature
    of that form, and the (former) form which includes that signature.  In
    other words, a message can't contain a signature of itself.  The code
    below stores a serialized manifest which includes the signature, and
    dynamically generates the signatureless form when it needs to verify
    the signature.

    An instance of ManifestCache stores, for each known validator, (a) its
    master public key, and (b) the most senior of all valid manifests it has
    seen for that validator, if any.  On startup, the [validator_token] config
    entry (which contains the manifest for this validator) is decoded and
    added to the manifest cache.  Other manifests are added as "gossip"
    received from xrpld peers, including ones for validators this node does not
    trust. Manifests for untrusted validators are capped (kMaxUntrustedCount)
    so peer gossip cannot grow the cache without bound; trusted validators are
    not capped. Entries are never evicted, so a stored revocation is permanent.

    When an ephemeral key is compromised, a new signing key pair is created,
    along with a new manifest vouching for it (with a higher sequence number),
    signed by the master key.  When an xrpld peer receives the new manifest,
    it verifies it with the master key and (assuming it's valid) discards the
    old ephemeral key and stores the new one.  If the master key itself gets
    compromised, a manifest with sequence number 0xFFFFFFFF will supersede a
    prior manifest and discard any existing ephemeral key without storing a
    new one.  These revocation manifests are loaded from the
    [validator_key_revocation] config entry as well as received as gossip from
    peers.  Since no further manifests for this master key will be accepted
    (since no higher sequence number is possible), and no signing key is on
    record, no validations will be accepted from the compromised validator.
*/

//------------------------------------------------------------------------------

struct Manifest
{
    /**
     * The manifest in serialized form. Never null.
     */
    std::shared_ptr<std::string const> serialized;

    /**
     * The master key associated with this manifest.
     */
    PublicKey masterKey;

    /**
     * The ephemeral key associated with this manifest.
     */
    // A revoked manifest does not have a signingKey
    // This field is specified as "optional" in manifestFormat's
    // SOTemplate
    std::optional<PublicKey> signingKey;

    /**
     * The sequence number of this manifest.
     */
    std::uint32_t sequence = 0;

    /**
     * The domain, if one was specified in the manifest; empty otherwise.
     */
    std::string domain;

    /**
     * The key form of a uov master key; null for every other key type.
     *
     * A PublicKey holds a uov key as its 33 byte validator reference, so
     * masterKey is that reference and the key form, which verifies the
     * master signature, is kept here. It is a view of the bytes of
     * `serialized`, which it keeps alive, so a caller that needs the 46,593
     * byte form holds it without a copy.
     */
    uov::SharedKeyForm masterKeyForm;

    /**
     * The key form of a uov signing key; null for every other key type.
     */
    uov::SharedKeyForm signingKeyForm;

    Manifest() = delete;

    Manifest(
        std::shared_ptr<std::string const> serialized,
        PublicKey const& masterKey,
        std::optional<PublicKey> const& signingKey,
        std::uint32_t seq,
        std::string domain,
        uov::SharedKeyForm masterKeyForm = {},
        uov::SharedKeyForm signingKeyForm = {})
        : serialized(std::move(serialized))
        , masterKey(masterKey)
        , signingKey(signingKey)
        , sequence(seq)
        , domain(std::move(domain))
        , masterKeyForm(std::move(masterKeyForm))
        , signingKeyForm(std::move(signingKeyForm))
    {
    }

    Manifest(Manifest const& other) = delete;
    Manifest&
    operator=(Manifest const& other) = delete;
    Manifest(Manifest&& other) = default;
    Manifest&
    operator=(Manifest&& other) = default;

    /**
     * Returns `true` if manifest signature is valid
     */
    [[nodiscard]] bool
    verify() const;

    /**
     * Verify the signatures and return the expansion of the signing key.
     *
     * @return std::nullopt when a signature does not verify. Else the
     *     expansion that the check of a uov signing key used, so the caller
     *     can keep the key without expanding it again; null when the signing
     *     key is not a uov key form or the manifest is a revocation.
     */
    [[nodiscard]] std::optional<uov::ExpandedKey>
    verifyExpanded() const;

    /**
     * Returns hash of serialized manifest data
     */
    [[nodiscard]] UInt256
    hash() const;

    /**
     * Returns `true` if manifest revokes master key
     */
    // The maximum possible sequence number means that the master key has
    // been revoked
    static bool
    revoked(std::uint32_t sequence);

    /**
     * Returns `true` if manifest revokes master key
     */
    [[nodiscard]] bool
    revoked() const;

    /**
     * Whether the master key or the signing key is a uov key.
     */
    [[nodiscard]] bool
    hasUovKey() const
    {
        return masterKeyForm || signingKeyForm;
    }

    /**
     * Returns manifest signature
     */
    [[nodiscard]] std::optional<Blob>
    getSignature() const;

    /**
     * Returns manifest master key signature
     */
    [[nodiscard]] Blob
    getMasterSignature() const;
};

/**
 * Format the specified manifest to a string for debugging purposes.
 */
std::string
to_string(Manifest const& m);

/**
 * Returns the hash of a serialized manifest, as Manifest::hash() does.
 *
 * @param serialized The bytes of a manifest that parses
 * @return SHA-512-half of the manifest prefix and the manifest
 * @throws std::runtime_error when `serialized` is not a serialized object
 */
[[nodiscard]] UInt256
manifestHash(Slice const& serialized);

/**
 * Largest manifest, in decoded bytes.
 *
 *   The largest manifest has a uov master key and a uov signing key, each a
 *   46,593 byte key form with a 3 byte length prefix, and two 135 byte
 *   signatures:
 *
 *       Field                    header + length + body = bytes
 *       sfVersion   (U16)           2          0      2      4
 *       sfSequence  (U32)           1          0      4      5
 *       sfPublicKey (46593)         1          3  46593  46597
 *       sfSigningPubKey (46593)     1          3  46593  46597
 *       sfSignature (135)           1          1    135    137
 *       sfMasterSignature (135)     2          1    135    138
 *       sfDomain    (128)           1          1    128    130
 *                                                        -----
 *                                                        93608
 *
 *   This bound leaves room above that; anything larger is refused before it
 *   is parsed. A peer's manifest is held to it with and without QuantumUOV.
 */
inline constexpr std::size_t kMaxManifestBytes = 96000;

static_assert(kMaxManifestBytes >= 93'608);

/**
 * Largest a valid manifest can be, in decoded bytes.
 *
 *   A manifest has a fixed set of fields. Each is serialized as a field header
 *   (1-2 bytes), an optional length prefix (1 byte up to 192 bytes of body,
 *   2 bytes up to 12480, 3 bytes above), and the field body. Taking every
 *   field at its largest gives the maximum, so anything larger cannot be a
 *   valid manifest. For a set with no uov algorithm, the largest public key
 *   and the largest signature are those of the algorithms in `enabled`. With
 *   the algorithms that need no amendment:
 *
 *       Field                 header + length + body = bytes
 *       sfVersion   (U16)        2          0     2     4
 *       sfSequence  (U32)        1          0     4     5
 *       sfPublicKey (33)         1          1    33    35
 *       sfSigningPubKey (33)     1          1    33    35
 *       sfSignature (72)         1          1    72    74
 *       sfMasterSignature (72)   2          1    72    75
 *       sfDomain    (128)        1          1   128   130
 *                                                    -----
 *                                                      358
 *
 *   A manifest holds a uov key as its key form, which is larger than the
 *   validator reference the table has, so a set with the uov algorithm gives
 *   @ref kMaxManifestBytes.
 *
 * @param enabled The algorithms a key of the manifest can have.
 * @return The size in bytes.
 */
[[nodiscard]] constexpr std::size_t
maxManifestBytes(EnabledAlgorithms enabled)
{
    for (auto const& algorithm : kKeyAlgorithms)
    {
        if (algorithm.type == KeyType::UOV && enabled.contains(algorithm))
            return kMaxManifestBytes;
    }

    auto const publicKey = maxPublicKeySize(enabled);
    auto const signature = maxSignatureSize(enabled);
    return 4 + 5 + (2 * (2 + publicKey)) + (2 + signature) + (3 + signature) + 130;
}

static_assert(maxManifestBytes(EnabledAlgorithms::alwaysEnabled()) == 358);

// A length prefix is 1 byte for a body of 192 bytes or fewer.
static_assert(
    maxPublicKeySize(EnabledAlgorithms::compiled()) <= 192 &&
    maxSignatureSize(EnabledAlgorithms::compiled()) <= 192);

/**
 * Largest a valid manifest can be, in base64 characters.
 *
 *   base64 encodes 3 bytes as 4 characters, so this is the encoded form of
 *   @ref kMaxManifestBytes. Callers that receive a base64 manifest should
 *   reject anything longer than this before decoding, to avoid allocating
 *   memory for an oversized input.
 */
constexpr std::size_t kMaxManifestBase64 =
    base64::encodedSize(maxManifestBytes(EnabledAlgorithms::compiled()));

/**
 * Default number of untrusted manifests to store in cache and allowed
 * in one Manifest message.
 *
 * Bounds unlisted validators two ways. In the cache, a manifest for a
 * brand-new unlisted key is rejected once this many are held, so peer gossip
 * cannot grow the cache without end. In a TMManifests message, this many are
 * sent and processed, so a peer sending its whole cache cannot force unbounded
 * work.
 *
 * Operators can override this with `[overlay] max_untrusted_count`. Both users
 * read the configured value and fall back to this default.
 */
constexpr std::size_t kMaxUntrustedCount = 300;

/**
 * Default number of trusted manifests allowed in a Manifest message.
 *
 * Trusted manifests are never dropped: every one this node holds is sent, and
 * every one received is processed, since dropping one would delay a validator
 * key rotation. A TMManifests message is bounded by kMaxManifestsMessageBytes
 * and holds at most this count plus kMaxUntrustedCount entries, in every
 * state: a sender splits its manifests into messages by bytes and by entries,
 * and a receiver refuses a message with more entries. A receiver whose two
 * counts add up to less than those of a sender refuses each message of that
 * sender with more entries than its own sum, which is a configuration
 * mismatch. Operators can override this with `[overlay] max_trusted_count`.
 */
constexpr std::size_t kMaxTrustedCount = 300;

/**
 * Number of untrusted manifests to store in cache and allowed
 * in one Manifest message..
 *
 * Returns the operator's override when one is configured, otherwise
 * @ref kMaxUntrustedCount. Config stores an override rather than the default
 * itself because the core module cannot depend on this module.
 *
 * @param configured The value from `[overlay] max_untrusted_count`, or
 *     `std::nullopt` when the operator did not set it.
 */
constexpr std::size_t
untrustedManifestCount(std::optional<std::size_t> const& configured)
{
    return configured.value_or(kMaxUntrustedCount);
}

/**
 * Number of trusted manifests allowed in a Manifest message.
 *
 * Not a cap on how many are sent or processed; see @ref kMaxTrustedCount.
 *
 * @param configured The value from `[overlay] max_trusted_count`, or
 *     `std::nullopt` when the operator did not set it.
 */
constexpr std::size_t
trustedManifestCount(std::optional<std::size_t> const& configured)
{
    return configured.value_or(kMaxTrustedCount);
}

/**
 * Largest number of entries in one TMManifests message.
 *
 * A sender puts no more entries in a message, and a receiver refuses a message
 * with more; see @ref kMaxTrustedCount.
 *
 * @param trusted The value from `[overlay] max_trusted_count`, or
 *     `std::nullopt` when the operator did not set it.
 * @param untrusted The value from `[overlay] max_untrusted_count`, or
 *     `std::nullopt` when the operator did not set it.
 */
constexpr std::size_t
maxManifestsMessageEntries(
    std::optional<std::size_t> const& trusted,
    std::optional<std::size_t> const& untrusted)
{
    return trustedManifestCount(trusted) + untrustedManifestCount(untrusted);
}

/**
 * Constructs Manifest from serialized string
 *
 * A key field holds a key a PublicKey holds, or a uov key form, which the
 * manifest names by its validator reference and keeps in masterKeyForm or
 * signingKeyForm.
 *
 * The largest manifest accepted is maxManifestBytes() of every algorithm
 * this build has. That is not a test of the keys: validatorKeysEnabled() is.
 *
 * @param s Serialized manifest string
 * @param journal Where a parse error is logged
 *
 * @return `std::nullopt` if string is invalid, also when the manifest holds
 *         a uov key form and bytes follow the end-of-object marker of its
 *         object. A manifest with classical keys only is read with such
 *         bytes, and `serialized` keeps them
 *
 * @note This does not verify manifest signatures.
 * `Manifest::verify` should be called after constructing manifest.
 */
/** @{ */
std::optional<Manifest>
deserializeManifest(Slice s, beast::Journal journal);

/**
 * Constructs Manifest from serialized string, with a chosen size limit.
 *
 * @param s Serialized manifest string
 * @param enabled Selects the largest manifest accepted:
 *        maxManifestBytes(enabled). It is not a test of the keys:
 *        validatorKeysEnabled() is.
 * @param journal Where a parse error is logged
 *
 * @return `std::nullopt` if string is invalid
 */
std::optional<Manifest>
deserializeManifest(Slice s, EnabledAlgorithms enabled, beast::Journal journal);

inline std::optional<Manifest>
deserializeManifest(
    std::string const& s,
    beast::Journal journal = beast::Journal(beast::Journal::getNullSink()))
{
    return deserializeManifest(makeSlice(s), journal);
}

template <class T>
std::optional<Manifest>
deserializeManifest(
    std::vector<T> const& v,
    beast::Journal journal = beast::Journal(beast::Journal::getNullSink()))
    requires(std::is_same_v<T, char> || std::is_same_v<T, unsigned char>)
{
    return deserializeManifest(makeSlice(v), journal);
}

/**
 * Constructs Manifest from an STObject holding its fields.
 *
 * @param st The manifest object, as carried in sfManifest
 * @param journal Journal for logging
 *
 * @return `std::nullopt` if the object is not a valid manifest
 */
std::optional<Manifest>
deserializeManifest(
    STObject const& st,
    beast::Journal journal = beast::Journal(beast::Journal::getNullSink()));

/**
 * Constructs Manifest from an STObject holding its fields, with a chosen size
 * limit.
 *
 * @param st The manifest object, as carried in sfManifest
 * @param enabled Selects the largest manifest accepted, as for the
 *        serialized form
 * @param journal Journal for logging
 *
 * @return `std::nullopt` if the object is not a valid manifest
 */
std::optional<Manifest>
deserializeManifest(STObject const& st, EnabledAlgorithms enabled, beast::Journal journal);
/** @} */

/**
 * Whether the rules accept the keys of a validator's manifest.
 *
 * Without QuantumUOV both keys are secp256k1 or Ed25519 keys. With it, a
 * secp256k1 or Ed25519 master may sign for a uov signing key, and a uov
 * master signs only for a uov signing key: it gives a classical signing key
 * nothing.
 *
 * @param m The manifest.
 * @param rules The rules in force for manifests.
 * @return false when a key is of a type the rules do not accept.
 */
[[nodiscard]] bool
validatorKeysEnabled(Manifest const& m, Rules const& rules);

/**
 * The key that a manifest key field names.
 *
 * @param field The bytes of sfPublicKey or sfSigningPubKey of a manifest.
 * @return Its secp256k1 or Ed25519 key, or the validator reference of its uov
 *     key form; std::nullopt for every other field.
 */
[[nodiscard]] std::optional<PublicKey>
manifestFieldKey(Slice const& field);

/**
 * Whether the keys of a manifest are accepted, for a caller with no Rules.
 *
 * @param m The manifest.
 * @param uovEnabled Whether QuantumUOV is enabled.
 * @return false when a key is of a type that is not accepted.
 */
[[nodiscard]] bool
validatorKeysEnabled(Manifest const& m, bool uovEnabled);

inline bool
operator==(Manifest const& lhs, Manifest const& rhs)
{
    // In theory, comparing the two serialized strings should be
    // sufficient.
    return lhs.sequence == rhs.sequence && lhs.masterKey == rhs.masterKey &&
        lhs.signingKey == rhs.signingKey && lhs.domain == rhs.domain &&
        *lhs.serialized == *rhs.serialized;
}

struct ValidatorToken
{
    std::string manifest;
    SecretKey validationSecret;
};

std::optional<ValidatorToken>
loadValidatorToken(
    std::vector<std::string> const& blob,
    beast::Journal journal = beast::Journal(beast::Journal::getNullSink()));

enum class ManifestDisposition {
    Accepted = 0,  ///< Manifest is valid

    Stale,  ///< Sequence is too old

    BadMasterKey,  ///< The master key is not acceptable to us

    BadEphemeralKey,  ///< The ephemeral key is not acceptable to us

    Invalid,  ///< Timely, but invalid signature

    UntrustedCapacity,  ///< Unlisted and limit reached

    /**
     * Unlisted, and its last manifest with a uov key was accepted less than
     * ManifestCache::kUntrustedUovUpdateInterval ago
     */
    UntrustedRate,
};

inline std::string
to_string(ManifestDisposition m)
{
    switch (m)
    {
        case ManifestDisposition::Accepted:
            return "accepted";
        case ManifestDisposition::Stale:
            return "stale";
        case ManifestDisposition::BadMasterKey:
            return "badMasterKey";
        case ManifestDisposition::BadEphemeralKey:
            return "badEphemeralKey";
        case ManifestDisposition::Invalid:
            return "invalid";
        case ManifestDisposition::UntrustedCapacity:
            return "untrustedCapacity";
        case ManifestDisposition::UntrustedRate:
            return "untrustedRate";
        default:
            return "unknown";
    }
}

/**
 * Whether a manifest counts against the 'untrusted' cache cap.
 *
 * Passed to `ManifestCache::applyManifest` with no default, so every caller
 * must choose. `Capped` is the safe, flood-resistant value; only listed or
 * configured keys should use `Uncapped`.
 */
enum class ManifestRateLimitCapPolicy : std::uint8_t {
    Capped,    ///< Subject to the untrusted cap (unlisted peer gossip)
    Uncapped,  ///< Bypasses the cap (listed/trusted or config manifests)
};

class DatabaseCon;

/**
 * Reads one ledger entry by keylet.
 *
 * ManifestCache reads manifests stored in the ledger through this function,
 * so this module does not depend on the ledger module. A caller passes a
 * function that calls ReadView::read on the ledger it means.
 */
using ManifestLedgerReader = std::function<std::shared_ptr<STLedgerEntry const>(Keylet const&)>;

/**
 * What ManifestCache::applyLedger found for the master keys it read.
 */
struct LedgerManifests
{
    /**
     * The number of ledger manifests that the cache newly accepted.
     */
    std::size_t accepted = 0;

    /**
     * The master keys given to applyLedger for which the cache holds a
     * manifest with a higher sequence than the ledger does.
     */
    std::vector<PublicKey> heldNewer;
};

/**
 * Remembers manifests with the highest sequence number.
 */
class ManifestCache
{
private:
    beast::Journal j_;
    std::shared_mutex mutable mutex_;

    /**
     * Active manifests stored by master public key.
     */
    HashMap<PublicKey, Manifest> map_;

    /**
     * Master public keys stored by current ephemeral public key.
     */
    HashMap<PublicKey, PublicKey> signingToMasterKeys_;

    std::atomic<std::uint32_t> seq_{0};

    /**
     * The expansion of the uov signing key of each manifest the cache holds,
     * trusted or not, by master public key. A manifest with no uov signing
     * key has no entry. An entry lives as long as its manifest.
     */
    HashMap<PublicKey, uov::ExpandedKey> expandedKeys_;

    /**
     * Master keys of cached manifests for validators this node does not list.
     *
     * One entry per capped key in `map_`; its size enforces the cap below.
     * A key is added when first cached under `Capped` and removed when it
     * becomes listed (see `promoteToTrusted`) or an `Uncapped` update arrives,
     * never re-added on de-listing. Uncapped keys are not tracked here.
     */
    HashSet<PublicKey> untrustedKeys_;

    /**
     * Maximum number of untrusted master keys kept in the cache.
     *
     * Once reached, a manifest for a brand-new unlisted key is rejected. Set
     * from the config, defaulting to @ref kMaxUntrustedCount.
     */
    std::size_t const maxUntrustedCount_;

    /**
     * Running count of manifests rejected because the untrusted cap was full.
     *
     * Drives throttled logging (see `kUntrustedRejectCount`). Atomic because
     * `applyManifest` may run concurrently.
     */
    std::atomic<std::uint64_t> untrustedRejectCount_{0};

    /**
     * Number of cap rejections between summary warnings.
     *
     * @see untrustedRejectCount_
     */
    static constexpr std::uint64_t kUntrustedRejectCount = 10000;

    /**
     * Ephemeral keys already probed against the ledger, and at which ledger.
     *
     * Bounds the reads driven by incoming validations to one per key per
     * ledger. A key that resolves does not come back here: the mapping then
     * lives in signingToMasterKeys_ and applyLedgerSigningKey() answers from
     * it before reaching this map.
     *
     * The keys come from peers, so the map has a hardened hash.
     *
     * Guarded by probedMutex_.
     */
    HardenedHashMap<PublicKey, std::uint32_t> probed_;
    std::mutex mutable probedMutex_;

    /**
     * The sequence of the ledger manifest that applyManifest() last refused
     * for a master key that applyLedger() read.
     *
     * A ledger manifest with that sequence is not verified again. The keys
     * are the master keys given to applyLedger() and the master keys of
     * map_.
     *
     * Guarded by mutex_.
     */
    HashMap<PublicKey, std::uint32_t> declined_;

    Stopwatch& clock_;

    /**
     * When the server last accepted a manifest with a uov key under the cap,
     * by master key.
     *
     * Holds only master keys counted against the untrusted cap, so it has at
     * most maxUntrustedCount_ entries. Guarded by mutex_.
     */
    HashMap<PublicKey, Stopwatch::time_point> untrustedUovUpdates_;

public:
    /**
     * Ceiling on remembered ephemeral key probes before they are dropped.
     *
     * A cache of negatives, so dropping it costs at most one extra ledger
     * read per key.
     */
    static constexpr std::size_t kProbeLimit = 4096;

    /**
     * The shortest time between two accepted manifests with a uov key of one
     * untrusted master key. A revocation does not wait.
     *
     * Each such manifest costs a key expansion and a relay of up to
     * @ref kMaxManifestBytes to every peer.
     */
    static constexpr std::chrono::minutes kUntrustedUovUpdateInterval{10};

    /**
     * @param j Journal for logging.
     *
     * @param maxUntrustedCount Untrusted master keys to keep. Pass the
     *     configured value; defaults to @ref kMaxUntrustedCount. Taken as a
     *     parameter because this module cannot depend on the config.
     *
     * @param clock The clock for @ref kUntrustedUovUpdateInterval; must
     *     outlive the cache.
     */
    explicit ManifestCache(
        beast::Journal j = beast::Journal(beast::Journal::getNullSink()),
        std::size_t maxUntrustedCount = kMaxUntrustedCount,
        Stopwatch& clock = stopwatch())
        : j_(j), maxUntrustedCount_(maxUntrustedCount), clock_(clock)
    {
    }

    /**
     * A monotonically increasing number used to detect new manifests.
     */
    std::uint32_t
    sequence() const
    {
        return seq_.load();
    }

    /**
     * @return The number of cached master keys counted against the untrusted cap.
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    [[nodiscard]] std::size_t
    untrustedKeyCount() const;

    /**
     * A key becomes exempt when it is listed (see `promoteToTrusted`) or when an
     * uncapped manifest for it is accepted, and stays exempt afterwards. A
     * rejected manifest, for example a stale or invalid one, exempts nothing. Every key
     * in `untrustedKeys_` is also in `map_`, so this never underflows.
     *
     * @return The number of cached master keys exempt from the untrusted cap.
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    [[nodiscard]] std::size_t
    uncappedKeyCount() const;

    /**
     * @return The cap on untrusted master keys this cache enforces: the value
     *   passed to the constructor, which is the configured cap in production
     *   and defaults to `kMaxUntrustedCount`.
     */
    [[nodiscard]] std::size_t
    maxUntrustedCount() const
    {
        return maxUntrustedCount_;
    }

    /**
     * Returns master key's current signing key.
     *
     * @param pk Master public key
     *
     * @return pk if no known signing key from a manifest
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    std::optional<PublicKey>
    getSigningKey(PublicKey const& pk) const;

    /**
     * Returns ephemeral signing key's master public key.
     *
     * @param pk Ephemeral signing public key
     *
     * @return pk if signing key is not in a valid manifest
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    PublicKey
    getMasterKey(PublicKey const& pk) const;

    /**
     * Returns the uov key form that a validator reference names.
     *
     * @param pk A signing key: a validator reference, or any other key
     *
     * @return The key form the current manifest whose signing key is `pk`
     *     holds, shared and not copied; null when no current manifest has
     *     that signing key, or when it is not a uov key.
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    uov::SharedKeyForm
    getSigningKeyForm(PublicKey const& pk) const;

    /**
     * Returns master key's current manifest sequence.
     *
     * @return sequence corresponding to Master public key
     *   if configured or std::nullopt otherwise
     */
    std::optional<std::uint32_t>
    getSequence(PublicKey const& pk) const;

    /**
     * Returns domain claimed by a given public key
     *
     * @return domain corresponding to Master public key
     *   if present, otherwise std::nullopt
     */
    std::optional<std::string>
    getDomain(PublicKey const& pk) const;

    /**
     * Returns manifest corresponding to a given public key
     *
     * @return manifest corresponding to Master public key
     *   if present, otherwise std::nullopt
     */
    std::optional<std::string>
    getManifest(PublicKey const& pk) const;

    /**
     * Returns `true` if master key has been revoked in a manifest.
     *
     * @param pk Master public key
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    bool
    revoked(PublicKey const& pk) const;

    /**
     * Add manifest to cache.
     *
     * A brand-new unlisted key is rejected once the untrusted cap is full;
     * updates to a cached key and `Uncapped` manifests bypass the cap. The
     * caller decides `cap` before calling so the cache lock is not held while
     * consulting the validator list, which would risk a lock-ordering deadlock.
     *
     * @param m Manifest to add
     *
     * @param cap `Uncapped` skips the untrusted cap; use it for keys that are
     *     listed, configured, or loaded from the DB. Note `Uncapped` does not
     *     assert the key is currently trusted (a DB entry may predate a
     *     de-listing). Callers must state this explicitly so a manifest is
     *     never left uncapped by omission.
     *
     * @return `Accepted` if stored, `Stale` if superseded, `Invalid`/
     *         `BadEphemeralKey` if malformed, or `UntrustedCapacity` if the
     *         untrusted cap is full.
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    ManifestDisposition
    applyManifest(Manifest m, ManifestRateLimitCapPolicy cap);

    /**
     * Stop counting a master key against the untrusted cap.
     *
     * Called when a cached untrusted key becomes listed, freeing its slot.
     * Idempotent and a no-op for keys that were never counted.
     *
     * @param pk Master public key that is now listed/trusted
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    void
    promoteToTrusted(PublicKey const& pk);

    /**
     * Returns the sequence and serialized form of a held manifest.
     *
     * Unlike getManifest() and getSequence(), a revoked master key is
     * reported rather than skipped. Those two answer "what should I trust",
     * for which a revocation is correctly nothing; a caller republishing what
     * it holds needs the revocation most of all.
     *
     * @param pk Master public key
     *
     * @return the sequence and the serialized manifest, or nullopt if no
     *     manifest is held for `pk`
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    std::optional<std::pair<std::uint32_t, std::string>>
    getRawManifest(PublicKey const& pk) const;

    /**
     * Ingest manifests published on-ledger.
     *
     * Reads keylet::manifest() for each supplied master key and for each
     * master key the cache holds a manifest of, reconstructs any manifest
     * found and feeds it through applyManifest(), so an on-chain manifest is
     * subject to exactly the same staleness, revocation and
     * key-reuse rules -- and the same signature check -- as one arriving by
     * peer gossip or in a published list. It is a third source of manifests,
     * not a more trusted one.
     *
     * Probes a known key set rather than scanning the ledger's transactions:
     * this costs one SHAMap read per key, and picks up manifests published in
     * ledgers this node never saw.
     *
     * The supplied keys are the caller's trusted master keys, so their
     * manifests are applied `Uncapped`. A manifest of a key that only the
     * cache holds is applied `Capped`, so the key stays counted against the
     * untrusted cap, and the key is not reported as held newer.
     *
     * Each entry is read once. A manifest that is not newer than the one
     * held, that is stored under a key that is not its master key, that has
     * a key of a type that is not accepted, or that applyManifest() refused
     * at the same sequence before, is not verified.
     *
     * @param read Reads an entry from the ledger to probe
     * @param masterKeys Trusted master public keys to probe for, besides the
     *     master keys the cache holds
     *
     * @return the number of manifests newly accepted, and the keys of
     *     `masterKeys` for which the cache holds a newer manifest than the
     *     ledger
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    LedgerManifests
    applyLedger(ManifestLedgerReader const& read, HashSet<PublicKey> const& masterKeys);

    /**
     * Add a manifest received from a peer, unless the ledger holds a manifest
     * of the same master key that is not older.
     *
     * The ledger is read at most one time, and only for a manifest that is
     * newer than the one held for its master key, or that is `Uncapped` and
     * of a master key that the cache holds no manifest of. A `Capped`
     * manifest of a master key that the cache holds no manifest of gets no
     * read: applyLedger() reads the entry of that key after the cache holds
     * the key.
     *
     * When the ledger is read and the manifest at keylet::manifest() of the
     * master key of `m` has that master key, keys of a type that is
     * accepted, other bytes than `m` and a sequence that is not below that
     * of `m`, the ledger's manifest goes
     * through applyManifest() before `m`. When the result is `Accepted` or
     * `Stale`, `m` is not applied. So a revocation or a rotation that the
     * ledger holds is not replaced by an older manifest from a peer. In each
     * other case `m` goes through applyManifest().
     *
     * @param read Reads an entry from the ledger to check against
     * @param m Manifest received
     * @param policy The cap policy for `m` and for the ledger's manifest; see
     *     applyManifest()
     *
     * @return `Stale` if the cache now holds the ledger's manifest or a
     *     newer one, else the result of applyManifest() for `m`
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    [[nodiscard]] ManifestDisposition
    applyGossip(ManifestLedgerReader const& read, Manifest&& m, ManifestRateLimitCapPolicy policy);

    /**
     * Resolve an ephemeral signing key against a manifest published on-ledger.
     *
     * applyLedger() probes a known master key set, which cannot help a key
     * this node has no manifest for: the master key is exactly what is
     * missing. SetManifest writes a second copy of every manifest keyed by
     * its ephemeral key, so that case is one read rather than a search.
     *
     * Anything found is fed through applyManifest() `Capped`, so an on-chain
     * manifest faces the same signature check, the same staleness,
     * revocation and key-reuse rules, and the same untrusted cap as one
     * arriving by gossip. The ledger is a transport here, not an authority:
     * the answer is read back out of the cache rather than taken from the
     * ledger object, because applyManifest() may decline it.
     *
     * A key is probed at most once per ledger, and a key that resolves is
     * answered from the cache thereafter without any ledger read.
     *
     * @param read Reads an entry from the ledger to probe
     * @param ledgerSeq Sequence of the ledger `read` reads
     * @param signingKey Ephemeral public key to resolve
     *
     * @return the master key now associated with signingKey, if any
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    std::optional<PublicKey>
    applyLedgerSigningKey(
        ManifestLedgerReader const& read,
        std::uint32_t ledgerSeq,
        PublicKey const& signingKey);

    /**
     * Populate manifest cache with manifests in database and config.
     *
     * @param dbCon Database connection with dbTable
     *
     * @param dbTable Database table
     *
     * @param configManifest Base64 encoded manifest for local node's
     *     validator keys
     *
     * @param configRevocation Base64 encoded validator key revocation
     *     from the config
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    bool
    load(
        DatabaseCon& dbCon,
        std::string const& dbTable,
        std::string const& configManifest,
        std::vector<std::string> const& configRevocation);

    /**
     * Populate manifest cache with manifests in database.
     *
     * @param dbCon Database connection with dbTable
     *
     * @param dbTable Database table
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    void
    load(DatabaseCon& dbCon, std::string const& dbTable);

    /**
     * Save cached manifests to database.
     *
     * @param dbCon Database connection with `ValidatorManifests` table
     *
     * @param isTrusted Function that returns true if manifest is trusted
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    void
    save(
        DatabaseCon& dbCon,
        std::string const& dbTable,
        std::function<bool(PublicKey const&)> const& isTrusted);

    /**
     * Invokes the callback once for every populated manifest.
     *
     * @note Do not call ManifestCache member functions from within the
     * callback. This can re-lock the mutex from the same thread, which is UB.
     * @note Do not write ManifestCache member variables from within the
     * callback. This can lead to data races.
     *
     * @param f Function called for each manifest
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    template <class Function>
    void
    forEachManifest(Function&& f) const
    {
        std::shared_lock const lock{mutex_};
        for (auto const& [_, manifest] : map_)
        {
            (void)_;
            f(manifest);
        }
    }

    /**
     * Invokes the callback once for every populated manifest.
     *
     * @note Do not call ManifestCache member functions from within the
     * callback. This can re-lock the mutex from the same thread, which is UB.
     * @note Do not write ManifestCache member variables from
     * within the callback. This can lead to data races.
     *
     * @param pf Pre-function called with the maximum number of times f will be
     *     called (useful for memory allocations)
     *
     * @param f Function called for each manifest
     *
     * @par Thread Safety
     *
     * May be called concurrently
     */
    template <class PreFun, class EachFun>
    void
    forEachManifest(PreFun&& pf, EachFun&& f) const
    {
        std::shared_lock const lock{mutex_};
        pf(map_.size());
        for (auto const& [_, manifest] : map_)
        {
            (void)_;
            f(manifest);
        }
    }
};

}  // namespace xrpl
