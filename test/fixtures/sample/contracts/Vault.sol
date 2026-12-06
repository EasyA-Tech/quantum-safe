// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract Vault {
    function check(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        return ecrecover(digest, v, r, s); // expect: CHAIN
    }
    function checkAny(address owner, bytes32 digest, bytes memory sig) internal view returns (bool) {
        return SignatureChecker.isValidSignatureNow(owner, digest, sig); // expect: OK
    }
    function checkContract(address owner, bytes32 digest, bytes memory sig) internal view returns (bool) {
        return ISignatureValidator(owner).isValidSignature(digest, sig) == EIP1271_MAGIC_VALUE; // expect: OK
    }
    function checkPasskey(bytes32 digest, bytes32 r, bytes32 s, uint256 x, uint256 y) internal view returns (bool) {
        return p256Verify(digest, r, s, x, y); // expect: CHAIN
    }
    function delegated(address a) internal view returns (bool) {
        return bytes3(a.code) == 0xef0100; // expect: CHAIN
    }
    function secp256r1Order() internal pure returns (uint256) {
        return 0; // a secp256k1-free helper: expect: none
    }
}
