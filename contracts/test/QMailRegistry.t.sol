// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../src/QMailRegistry.sol";

contract QMailRegistryTest is Test {
    QMailRegistry registry;
    uint256 serverKey = 0xA11CE;
    uint256 ownerKey = 0xB0B;
    address serverSigner;
    address owner;

    function setUp() public {
        registry = new QMailRegistry();
        serverSigner = vm.addr(serverKey);
        owner = vm.addr(ownerKey);
        registry.setServerSigner("a.qmail.test", serverSigner);
        vm.deal(owner, 1 ether);
    }

    function _digest(string memory name, string memory server, address who,
        string memory keyCid, string memory listCid) internal view returns (bytes32) {
        return registry.authorizationDigest(name, server, who, keyCid, listCid);
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, ethHash);
        return abi.encodePacked(r, s, v);
    }

    function testPublishAndUpdateAndRevoke() public {
        bytes32 digest = _digest("alice", "a.qmail.test", owner, "QmKey", "QmList");
        bytes memory proof = _sign(serverKey, digest);
        vm.prank(owner);
        registry.publish("alice", "a.qmail.test", "QmKey", "QmList", 1, proof);
        (address gotOwner, string memory key, string memory list, uint64 ver, bool revoked) =
            registry.getRecord("alice", "a.qmail.test");
        assertEq(gotOwner, owner);
        assertEq(key, "QmKey");
        assertEq(list, "QmList");
        assertEq(ver, 1);
        assertFalse(revoked);

        // Stale version is rejected.
        vm.prank(owner);
        vm.expectRevert("stale version");
        registry.publish("alice", "a.qmail.test", "QmKey2", "QmList2", 1, _sign(serverKey, _digest("alice", "a.qmail.test", owner, "QmKey2", "QmList2")));

        // Update works with a fresh proof and higher version.
        bytes memory proof2 = _sign(serverKey, _digest("alice", "a.qmail.test", owner, "QmKey2", "QmList2"));
        vm.prank(owner);
        registry.publish("alice", "a.qmail.test", "QmKey2", "QmList2", 2, proof2);
        (, key, list, ver, ) = registry.getRecord("alice", "a.qmail.test");
        assertEq(key, "QmKey2");
        assertEq(list, "QmList2");
        assertEq(ver, 2);

        vm.prank(owner);
        registry.revoke("alice", "a.qmail.test");
        (,,,, revoked) = registry.getRecord("alice", "a.qmail.test");
        assertTrue(revoked);
    }

    function testRejectsWrongSignerAndSquatting() public {
        uint256 attackerKey = 0xBAD;
        bytes memory badProof = _sign(attackerKey, _digest("bob", "a.qmail.test", owner, "QmKey", "QmList"));
        vm.prank(owner);
        vm.expectRevert("bad server proof");
        registry.publish("bob", "a.qmail.test", "QmKey", "QmList", 1, badProof);

        // A server without an authorised signer cannot publish either.
        bytes memory proof = _sign(serverKey, _digest("bob", "evil.test", owner, "QmKey", "QmList"));
        vm.prank(owner);
        vm.expectRevert("server not authorised");
        registry.publish("bob", "evil.test", "QmKey", "QmList", 1, proof);
    }

    function testRevokedRecordCannotBeUpdated() public {
        bytes memory proof = _sign(serverKey, _digest("alice", "a.qmail.test", owner, "QmKey", "QmList"));
        vm.prank(owner);
        registry.publish("alice", "a.qmail.test", "QmKey", "QmList", 1, proof);
        vm.prank(owner);
        registry.revoke("alice", "a.qmail.test");
        bytes memory proof2 = _sign(serverKey, _digest("alice", "a.qmail.test", owner, "QmKey2", "QmList2"));
        vm.prank(owner);
        vm.expectRevert("revoked");
        registry.publish("alice", "a.qmail.test", "QmKey2", "QmList2", 2, proof2);
    }
}
