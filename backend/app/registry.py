"""Server-side proof that it authorises a name for the on-chain registry.

The chain record binds name@server to an owner wallet and CIDs.  To stop
someone squatting another server's namespace, the contract only accepts a
record accompanied by an ECDSA signature from a wallet the contract's admin has
authorised for that server.  This module builds the exact digest the contract
verifies and signs it with this server's registry key.

These wallet signatures are secp256k1 and are NOT post-quantum; the
post-quantum identity remains the ML-KEM/ML-DSA key bundle referenced by CID.
"""
from __future__ import annotations

from eth_abi import encode
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak, to_checksum_address

from .config import Settings


class RegistryError(Exception):
    pass


def authorization_digest(name: str, server: str, owner: str, key_cid: str,
                         server_list_cid: str, chain_id: int, contract: str) -> bytes:
    packed = encode(
        ["string", "string", "address", "string", "string", "uint256", "address"],
        [server, name, to_checksum_address(owner), key_cid, server_list_cid,
         int(chain_id), to_checksum_address(contract)],
    )
    return keccak(packed)


def sign_authorization(settings: Settings, name: str, owner: str, key_cid: str,
                       server_list_cid: str) -> dict:
    if not settings.registry_signer_key:
        raise RegistryError("This server has no registry signing key configured")
    if not settings.registry_contract:
        raise RegistryError("This server has no registry contract configured")
    try:
        digest = authorization_digest(
            name, settings.domain, owner, key_cid, server_list_cid,
            settings.registry_chain_id, settings.registry_contract,
        )
        signed = Account.sign_message(encode_defunct(primitive=digest),
                                      private_key=settings.registry_signer_key)
    except Exception as e:
        raise RegistryError(f"could not sign authorisation: {e}") from None
    return {
        "name": name,
        "server": settings.domain,
        "owner": to_checksum_address(owner),
        "keyBundleCid": key_cid,
        "serverListCid": server_list_cid,
        "chainId": settings.registry_chain_id,
        "contract": to_checksum_address(settings.registry_contract),
        "digest": "0x" + digest.hex(),
        "proof": "0x" + bytes(signed.signature).hex(),
    }
