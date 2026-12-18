// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Optional on-chain verifier for post-quantum signatures (a Solidity verifier today,
///         or a thin wrapper over a future precompile such as EIP-8051 / EIP-8355).
///         Called with STATICCALL, so a verifier cannot change state or re-enter the registry.
interface IPQVerifier {
    function verify(
        uint8 algorithm,
        bytes calldata publicKey,
        bytes32 digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool);
}

/// @title Qubix Ledger Registry
/// @notice Lets any account publish a post-quantum (PQ) public key, a binding proof signed by that
///         PQ key, and its migration status. No owner, no admin, no upgrades, no custody of funds.
/// @dev    Binding proofs are verified off-chain by default (ML-DSA in Solidity costs ~1.2M+ gas today).
///         Records are written by msg.sender, i.e. still authorised by ECDSA for EOAs: the registry is
///         evidence of migration intent established *before* Q-day, not a quantum-proof lock. Whoever
///         controls the ECDSA key can rotate the PQ key; keyRegisteredAt and the KeyRegistered event
///         history make every rotation visible, so readers must judge the CURRENT key by its own age.
contract QubixLedgerRegistry {
    enum Status {
        None,
        Active,
        Migrated,
        Revoked
    }

    struct Record {
        uint8 algorithm;
        Status status;
        uint64 nonce; // number of keys ever registered by this owner (next binding nonce)
        uint64 firstRegisteredAt; // first registration by this owner (account history only)
        uint64 keyRegisteredAt; // when the CURRENT key was registered; resets on every rotation
        uint64 updatedAt;
        bytes32 keyHash; // keccak256(publicKey) of the current key
        address migratedTo; // PQ-secured account that now holds this owner's assets/authority
        address verifier; // non-zero if the current proof was checked on-chain by this verifier
    }

    string public constant NAME = "Qubix Ledger";
    string public constant VERSION = "1";
    /// @notice ML-DSA context string used for binding signatures (FIPS 204 domain separation).
    string public constant BINDING_CONTEXT = "QUBIX-LEDGER/BIND/v1";
    uint256 public constant MAX_PROOF_LENGTH = 8192;

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant BINDING_TYPEHASH =
        keccak256("QubixBinding(address owner,uint8 algorithm,bytes32 keyHash,uint64 nonce)");

    mapping(address => Record) private _records;

    event KeyRegistered(
        address indexed owner,
        uint8 indexed algorithm,
        bytes32 indexed keyHash,
        uint64 nonce,
        bytes32 digest,
        address verifier,
        bytes publicKey,
        bytes proof
    );
    event Migrated(address indexed owner, address indexed migratedTo);
    event Revoked(address indexed owner, bytes32 indexed keyHash);

    error UnknownAlgorithm(uint8 algorithm);
    error BadPublicKeyLength(uint256 expected, uint256 actual);
    error BadProofLength(uint256 actual);
    error ProofRejected();
    error ZeroVerifier();
    error NotActive();
    error NothingToRevoke();
    error BadMigrationTarget();

    // --------------------------------------------------------------------- views

    /// @notice Public key length for each supported algorithm id; 0 = unsupported.
    ///         1-3: ML-DSA-44/65/87 (FIPS 204), 4-5: SLH-DSA-SHA2/SHAKE-128s (FIPS 205),
    ///         6-7: FN-DSA-512/1024 (FIPS 206, draft).
    function publicKeyLength(uint8 algorithm) public pure returns (uint256) {
        if (algorithm == 1) return 1312;
        if (algorithm == 2) return 1952;
        if (algorithm == 3) return 2592;
        if (algorithm == 4 || algorithm == 5) return 32;
        if (algorithm == 6) return 897;
        if (algorithm == 7) return 1793;
        return 0;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(NAME)), keccak256(bytes(VERSION)), block.chainid, address(this))
        );
    }

    /// @notice EIP-712 digest that the PQ key must sign (with BINDING_CONTEXT) to bind itself to `owner`.
    function bindingDigest(address owner, uint8 algorithm, bytes32 keyHash, uint64 nonce)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(BINDING_TYPEHASH, owner, algorithm, keyHash, nonce));
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    function getRecord(address owner) external view returns (Record memory) {
        return _records[owner];
    }

    /// @notice Binding nonce the caller's next proof must use.
    function nextNonce(address owner) external view returns (uint64) {
        return _records[owner].nonce;
    }

    // ------------------------------------------------------------------- actions

    /// @notice Register (or rotate to) a PQ public key. The proof is stored in the event log for anyone
    ///         to verify off-chain against bindingDigest(msg.sender, algorithm, keccak256(publicKey), nonce).
    function registerKey(uint8 algorithm, bytes calldata publicKey, bytes calldata proof) external {
        _register(algorithm, publicKey, proof, IPQVerifier(address(0)));
    }

    /// @notice Same as registerKey, but also checks the proof on-chain with a caller-chosen verifier.
    ///         Readers decide which verifier addresses they trust; the registry trusts none.
    function registerKeyVerified(uint8 algorithm, bytes calldata publicKey, bytes calldata proof, IPQVerifier verifier)
        external
    {
        if (address(verifier) == address(0)) revert ZeroVerifier();
        _register(algorithm, publicKey, proof, verifier);
    }

    /// @notice Declare that this account's assets/authority now live at a PQ-secured account.
    function markMigrated(address newAccount) external {
        Record storage r = _records[msg.sender];
        if (r.status != Status.Active) revert NotActive();
        if (newAccount == address(0) || newAccount == msg.sender) revert BadMigrationTarget();
        r.status = Status.Migrated;
        r.migratedTo = newAccount;
        r.updatedAt = uint64(block.timestamp);
        emit Migrated(msg.sender, newAccount);
    }

    /// @notice Withdraw the current key (e.g. suspected compromise). A new key can be registered later.
    function revoke() external {
        Record storage r = _records[msg.sender];
        if (r.status != Status.Active && r.status != Status.Migrated) revert NothingToRevoke();
        r.status = Status.Revoked;
        r.updatedAt = uint64(block.timestamp);
        emit Revoked(msg.sender, r.keyHash);
    }

    // ------------------------------------------------------------------ internal

    function _register(uint8 algorithm, bytes calldata publicKey, bytes calldata proof, IPQVerifier verifier)
        private
    {
        {
            uint256 expected = publicKeyLength(algorithm);
            if (expected == 0) revert UnknownAlgorithm(algorithm);
            if (publicKey.length != expected) revert BadPublicKeyLength(expected, publicKey.length);
            if (proof.length == 0 || proof.length > MAX_PROOF_LENGTH) revert BadProofLength(proof.length);
        }

        Record storage r = _records[msg.sender];
        uint64 nonce = r.nonce;
        bytes32 keyHash = keccak256(publicKey);
        bytes32 digest = bindingDigest(msg.sender, algorithm, keyHash, nonce);

        if (address(verifier) != address(0)) {
            // view call => STATICCALL: the verifier cannot modify state or re-enter.
            if (!verifier.verify(algorithm, publicKey, digest, bytes(BINDING_CONTEXT), proof)) revert ProofRejected();
        }

        r.algorithm = algorithm;
        r.status = Status.Active;
        r.nonce = nonce + 1;
        if (r.firstRegisteredAt == 0) r.firstRegisteredAt = uint64(block.timestamp);
        r.keyRegisteredAt = uint64(block.timestamp);
        r.updatedAt = uint64(block.timestamp);
        r.keyHash = keyHash;
        r.migratedTo = address(0);
        r.verifier = address(verifier);

        emit KeyRegistered(msg.sender, algorithm, keyHash, nonce, digest, address(verifier), publicKey, proof);
    }
}
