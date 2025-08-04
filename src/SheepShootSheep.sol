// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

contract SheepShootSheep is Ownable, EIP712 {
    using ECDSA for bytes32;

    // Mapping to track which users have collected all 5 pieces
    mapping(address => bool) public collected;

    // Event emitted when a user claims they collected all 5 pieces
    event ClaimSheepCannon(address indexed user);

    // EIP-712 type hash for claim authorization
    bytes32 public constant CLAIM_TYPEHASH = 
        keccak256("Claim(address user)");

    // Custom errors
    error InvalidSignature();
    error UserAlreadyClaimed(address user);

    constructor() Ownable(msg.sender) EIP712("SheepShootSheep", "1") {}

    /**
     * @dev Allows a user to claim they collected all 5 pieces using the owner's signature
     * @param user The address of the user claiming the collection
     * @param signature The signature from the contract owner authorizing this claim
     */
    function claim(address user, bytes calldata signature) external {
        if (collected[user]) revert UserAlreadyClaimed(user);
        
        // Create the EIP-712 structured data hash
        bytes32 messageHash = _hashTypedDataV4(
            keccak256(abi.encode(CLAIM_TYPEHASH, user))
        );
        
        // Verify that the signature is from the contract owner
        address recoveredSigner = ECDSA.recover(messageHash, signature);
        if (recoveredSigner == address(0) || recoveredSigner != owner()) {
            revert InvalidSignature();
        }
        
        // Mark the user as having collected all pieces
        collected[user] = true;
        
        // Emit the event
        emit ClaimSheepCannon(user);
    }
}
