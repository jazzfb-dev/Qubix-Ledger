// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {QubixLedgerRegistry, IPQVerifier} from "../src/QubixLedgerRegistry.sol";

contract AcceptVerifier is IPQVerifier {
    function verify(uint8, bytes calldata, bytes32, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }
}

contract RejectVerifier is IPQVerifier {
    function verify(uint8, bytes calldata, bytes32, bytes calldata, bytes calldata) external pure returns (bool) {
        return false;
    }
}

/// Records what it was asked to verify (via a view-compatible check) so the test can assert the digest.
contract DigestCheckVerifier is IPQVerifier {
    bytes32 public immutable expected;
    constructor(bytes32 e) { expected = e; }
    function verify(uint8, bytes calldata, bytes32 digest, bytes calldata ctx, bytes calldata) external view returns (bool) {
        return digest == expected && keccak256(ctx) == keccak256("QUBIX-LEDGER/BIND/v1");
    }
}

/// Tries to write state during verify; must fail because the registry uses STATICCALL.
contract StatefulVerifier {
    uint256 public calls;
    function verify(uint8, bytes calldata, bytes32, bytes calldata, bytes calldata) external returns (bool) {
        calls++;
        return true;
    }
}

contract QubixLedgerRegistryTest is Test {
    QubixLedgerRegistry reg;
    address alice = address(0xA11CE);
    address bob = address(0xB0B);

    event KeyRegistered(address indexed owner, uint8 indexed algorithm, bytes32 indexed keyHash, uint64 nonce, bytes32 digest, address verifier, bytes publicKey, bytes proof);
    event Migrated(address indexed owner, address indexed migratedTo);
    event Revoked(address indexed owner, bytes32 indexed keyHash);

    function setUp() public {
        reg = new QubixLedgerRegistry();
        vm.warp(1_800_000_000);
    }

    function _pk(uint256 len, uint8 fill) internal pure returns (bytes memory b) {
        b = new bytes(len);
        for (uint256 i = 0; i < len; i++) b[i] = bytes1(fill);
    }

    function test_publicKeyLengths() public view {
        assertEq(reg.publicKeyLength(1), 1312);
        assertEq(reg.publicKeyLength(2), 1952);
        assertEq(reg.publicKeyLength(3), 2592);
        assertEq(reg.publicKeyLength(4), 32);
        assertEq(reg.publicKeyLength(6), 897);
        assertEq(reg.publicKeyLength(0), 0);
        assertEq(reg.publicKeyLength(8), 0);
    }

    function test_register_storesRecordAndEmits() public {
        bytes memory pk = _pk(1952, 0x11);
        bytes memory proof = _pk(3309, 0x22);
        bytes32 kh = keccak256(pk);
        bytes32 digest = reg.bindingDigest(alice, 2, kh, 0);

        vm.expectEmit(true, true, true, true, address(reg));
        emit KeyRegistered(alice, 2, kh, 0, digest, address(0), pk, proof);
        vm.prank(alice);
        reg.registerKey(2, pk, proof);

        QubixLedgerRegistry.Record memory r = reg.getRecord(alice);
        assertEq(r.algorithm, 2);
        assertEq(uint8(r.status), uint8(QubixLedgerRegistry.Status.Active));
        assertEq(r.nonce, 1);
        assertEq(r.firstRegisteredAt, 1_800_000_000);
        assertEq(r.keyRegisteredAt, 1_800_000_000);
        assertEq(r.keyHash, kh);
        assertEq(r.verifier, address(0));
        assertEq(reg.nextNonce(alice), 1);
    }

    function test_rotation_keepsFirstRegisteredAt_andBumpsNonce() public {
        vm.startPrank(alice);
        reg.registerKey(2, _pk(1952, 1), hex"01");
        vm.warp(1_900_000_000);
        reg.registerKey(1, _pk(1312, 2), hex"02");
        vm.stopPrank();
        QubixLedgerRegistry.Record memory r = reg.getRecord(alice);
        assertEq(r.firstRegisteredAt, 1_800_000_000);
        assertEq(r.keyRegisteredAt, 1_900_000_000, "rotation resets the key age");
        assertEq(r.updatedAt, 1_900_000_000);
        assertEq(r.nonce, 2);
        assertEq(r.algorithm, 1);
    }

    function test_revert_unknownAlgorithm() public {
        vm.expectRevert(abi.encodeWithSelector(QubixLedgerRegistry.UnknownAlgorithm.selector, uint8(9)));
        vm.prank(alice);
        reg.registerKey(9, _pk(32, 1), hex"01");
    }

    function test_revert_badKeyLength() public {
        vm.expectRevert(abi.encodeWithSelector(QubixLedgerRegistry.BadPublicKeyLength.selector, 1952, 1951));
        vm.prank(alice);
        reg.registerKey(2, _pk(1951, 1), hex"01");
    }

    function test_revert_badProofLength() public {
        vm.startPrank(alice);
        vm.expectRevert(abi.encodeWithSelector(QubixLedgerRegistry.BadProofLength.selector, 0));
        reg.registerKey(2, _pk(1952, 1), "");
        vm.expectRevert(abi.encodeWithSelector(QubixLedgerRegistry.BadProofLength.selector, 8193));
        reg.registerKey(2, _pk(1952, 1), _pk(8193, 1));
        vm.stopPrank();
    }

    function test_verified_paths() public {
        AcceptVerifier ok = new AcceptVerifier();
        RejectVerifier no = new RejectVerifier();
        vm.startPrank(alice);
        vm.expectRevert(QubixLedgerRegistry.ZeroVerifier.selector);
        reg.registerKeyVerified(2, _pk(1952, 1), hex"01", IPQVerifier(address(0)));
        vm.expectRevert(QubixLedgerRegistry.ProofRejected.selector);
        reg.registerKeyVerified(2, _pk(1952, 1), hex"01", no);
        reg.registerKeyVerified(2, _pk(1952, 1), hex"01", ok);
        vm.stopPrank();
        assertEq(reg.getRecord(alice).verifier, address(ok));
        // a later unverified rotation clears the verifier
        vm.prank(alice);
        reg.registerKey(2, _pk(1952, 3), hex"01");
        assertEq(reg.getRecord(alice).verifier, address(0));
    }

    function test_verifier_receivesExactDigestAndContext() public {
        bytes memory pk = _pk(1312, 7);
        DigestCheckVerifier v = new DigestCheckVerifier(reg.bindingDigest(alice, 1, keccak256(pk), 0));
        vm.prank(alice);
        reg.registerKeyVerified(1, pk, hex"01", IPQVerifier(address(v)));
        assertEq(reg.getRecord(alice).verifier, address(v));
    }

    function test_statefulVerifier_cannotWrite() public {
        StatefulVerifier s = new StatefulVerifier();
        vm.prank(alice);
        vm.expectRevert();
        reg.registerKeyVerified(2, _pk(1952, 1), hex"01", IPQVerifier(address(s)));
        assertEq(s.calls(), 0);
    }

    function test_migrate_and_revoke() public {
        vm.startPrank(alice);
        vm.expectRevert(QubixLedgerRegistry.NotActive.selector);
        reg.markMigrated(bob);
        vm.expectRevert(QubixLedgerRegistry.NothingToRevoke.selector);
        reg.revoke();

        reg.registerKey(2, _pk(1952, 1), hex"01");
        vm.expectRevert(QubixLedgerRegistry.BadMigrationTarget.selector);
        reg.markMigrated(address(0));
        vm.expectRevert(QubixLedgerRegistry.BadMigrationTarget.selector);
        reg.markMigrated(alice);

        vm.expectEmit(true, true, false, false, address(reg));
        emit Migrated(alice, bob);
        reg.markMigrated(bob);
        assertEq(uint8(reg.getRecord(alice).status), uint8(QubixLedgerRegistry.Status.Migrated));
        assertEq(reg.getRecord(alice).migratedTo, bob);

        reg.revoke();
        assertEq(uint8(reg.getRecord(alice).status), uint8(QubixLedgerRegistry.Status.Revoked));
        vm.expectRevert(QubixLedgerRegistry.NothingToRevoke.selector);
        reg.revoke();
        vm.stopPrank();
    }

    function test_recordsAreIsolatedPerOwner() public {
        vm.prank(alice);
        reg.registerKey(2, _pk(1952, 1), hex"01");
        assertEq(uint8(reg.getRecord(bob).status), 0);
        vm.prank(bob);
        vm.expectRevert(QubixLedgerRegistry.NotActive.selector);
        reg.markMigrated(alice);
    }

    function test_digest_isChainAndContractBound() public {
        bytes32 d1 = reg.bindingDigest(alice, 2, bytes32(uint256(1)), 0);
        QubixLedgerRegistry other = new QubixLedgerRegistry();
        assertTrue(d1 != other.bindingDigest(alice, 2, bytes32(uint256(1)), 0));
        vm.chainId(999);
        assertTrue(d1 != reg.bindingDigest(alice, 2, bytes32(uint256(1)), 0));
    }

    /// Cross-implementation vector: these exact values are also asserted by the TypeScript SDK
    /// (tests/registry.test.ts, "shared digest vector"). If either side changes, both tests fail.
    function test_digest_matchesSdkVector() public {
        address fixedReg = address(0xb1c5);
        vm.etch(fixedReg, address(new QubixLedgerRegistry()).code); // no immutables, so code is location-independent
        vm.chainId(11155111);
        QubixLedgerRegistry r = QubixLedgerRegistry(fixedReg);
        assertEq(r.domainSeparator(), 0xcaa32d220c4167dbbe1b51374b6f74b1753b941a35b257698f562d4e848e1142);
        assertEq(
            r.bindingDigest(address(0xA11CE), 2, keccak256(_pk(1952, 0x11)), 0),
            0x3e4121e8ca3c461b7067e68482d9b6fb8ad1e096359611ae876053fcf4ba6aa4
        );
    }

    function testFuzz_register_anyValidKeyBytes(bytes32 seed, uint8 alg) public {
        alg = uint8(bound(alg, 1, 7));
        uint256 len = reg.publicKeyLength(alg);
        bytes memory pk = new bytes(len);
        for (uint256 i = 0; i < len; i += 32) {
            bytes32 w = keccak256(abi.encode(seed, i));
            for (uint256 j = 0; j < 32 && i + j < len; j++) pk[i + j] = w[j];
        }
        vm.prank(alice);
        reg.registerKey(alg, pk, hex"01");
        assertEq(reg.getRecord(alice).keyHash, keccak256(pk));
    }
}
