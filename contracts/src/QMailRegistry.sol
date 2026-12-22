// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Q-Mail identity registry
/// @notice Maps name@server to an owner wallet, a signed key-bundle CID and a
/// signed server-list CID. The record is only changed with a server
/// authorisation proof (EIP-191 personal_sign over the digest below), so one
/// server cannot squat names in another server's namespace. Wallet signatures
/// are secp256k1 and are NOT post-quantum; the ML-DSA key bundle referenced by
/// keyBundleCid stays the post-quantum identity.
contract QMailRegistry {
    struct Record {
        address owner;
        string keyBundleCid;
        string serverListCid;
        uint64 version;
        bool revoked;
    }

    address public admin;
    mapping(bytes32 => address) public serverSigners;
    mapping(bytes32 => mapping(bytes32 => Record)) private records;

    event ServerSignerSet(string server, address indexed signer);
    event RecordUpdated(
        string name, string server, address indexed owner,
        string keyBundleCid, string serverListCid, uint64 version
    );
    event RecordRevoked(string name, string server, address indexed owner);

    modifier onlyAdmin() {
        require(msg.sender == admin, "not admin");
        _;
    }

    constructor() {
        admin = msg.sender;
    }

    function setServerSigner(string calldata server, address signer) external onlyAdmin {
        serverSigners[keccak256(bytes(server))] = signer;
        emit ServerSignerSet(server, signer);
    }

    function authorizationDigest(
        string calldata name,
        string calldata server,
        address owner,
        string calldata keyBundleCid,
        string calldata serverListCid
    ) public view returns (bytes32) {
        return keccak256(abi.encode(server, name, owner, keyBundleCid, serverListCid, block.chainid, address(this)));
    }

    function _recover(bytes32 digest, bytes calldata proof) internal pure returns (address) {
        require(proof.length == 65, "bad proof length");
        bytes32 r = bytes32(proof[0:32]);
        bytes32 s = bytes32(proof[32:64]);
        uint8 v = uint8(proof[64]);
        require(v == 27 || v == 28, "bad v");
        return ecrecover(keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)), v, r, s);
    }

    function publish(
        string calldata name,
        string calldata server,
        string calldata keyBundleCid,
        string calldata serverListCid,
        uint64 version,
        bytes calldata proof
    ) external {
        require(bytes(name).length > 0 && bytes(server).length > 0, "empty");
        bytes32 serverKey = keccak256(bytes(server));
        bytes32 nameKey = keccak256(bytes(name));
        address signer = serverSigners[serverKey];
        require(signer != address(0), "server not authorised");
        bytes32 digest = authorizationDigest(name, server, msg.sender, keyBundleCid, serverListCid);
        require(_recover(digest, proof) == signer, "bad server proof");
        Record storage rec = records[serverKey][nameKey];
        require(!rec.revoked, "revoked");
        require(version > rec.version, "stale version");
        rec.owner = msg.sender;
        rec.keyBundleCid = keyBundleCid;
        rec.serverListCid = serverListCid;
        rec.version = version;
        emit RecordUpdated(name, server, msg.sender, keyBundleCid, serverListCid, version);
    }

    function revoke(string calldata name, string calldata server) external {
        bytes32 serverKey = keccak256(bytes(server));
        bytes32 nameKey = keccak256(bytes(name));
        Record storage rec = records[serverKey][nameKey];
        require(rec.owner != address(0) && (msg.sender == rec.owner || msg.sender == admin), "not owner");
        rec.revoked = true;
        rec.version += 1;
        emit RecordRevoked(name, server, rec.owner);
    }

    function getRecord(string calldata name, string calldata server)
        external
        view
        returns (address owner, string memory keyBundleCid, string memory serverListCid, uint64 version, bool revoked)
    {
        Record storage rec = records[keccak256(bytes(server))][keccak256(bytes(name))];
        return (rec.owner, rec.keyBundleCid, rec.serverListCid, rec.version, rec.revoked);
    }
}
