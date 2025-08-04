// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

import {Test, console} from "forge-std/Test.sol";
import {SheepShootSheep} from "../src/SheepShootSheep.sol";

contract SheepShootSheepTest is Test {
    SheepShootSheep public world;
    
    // Test accounts
    address public owner;
    address public user1;
    address public user2;
    address public nonOwner;
    
    // Private keys for signing
    uint256 public ownerPrivateKey;
    uint256 public nonOwnerPrivateKey;
    
    // Events for testing
    event ClaimSheepCannon(address indexed user);
    
    function setUp() public {
        // Create test accounts with known private keys
        ownerPrivateKey = 0x1;
        nonOwnerPrivateKey = 0x2;
        
        owner = vm.addr(ownerPrivateKey);
        nonOwner = vm.addr(nonOwnerPrivateKey);
        
        user1 = makeAddr("user1");
        user2 = makeAddr("user2");
        
        // Deploy contract as owner
        vm.prank(owner);
        world = new SheepShootSheep();
    }
    
    function test_InitialState() public view {
        // Check initial state
        assertEq(world.owner(), owner);
        assertFalse(world.collected(user1));
        assertFalse(world.collected(user2));
    }
    
    function test_SuccessfulClaim() public {
        // Create signature for user1
        bytes memory signature = _createValidSignature(user1, ownerPrivateKey);
        
        // Expect event emission
        vm.expectEmit(true, false, false, false);
        emit ClaimSheepCannon(user1);
        
        // Claim should succeed
        world.claim(user1, signature);
        
        // Check state
        assertTrue(world.collected(user1));
        assertFalse(world.collected(user2));
    }
    
    function test_MultipleUsersClaim() public {
        // Create signatures for both users
        bytes memory signature1 = _createValidSignature(user1, ownerPrivateKey);
        bytes memory signature2 = _createValidSignature(user2, ownerPrivateKey);
        
        // Both should be able to claim
        world.claim(user1, signature1);
        world.claim(user2, signature2);
        
        // Check both are marked as collected
        assertTrue(world.collected(user1));
        assertTrue(world.collected(user2));
    }
    
    function test_RevertWhen_UserAlreadyClaimed() public {
        // Create signature for user1
        bytes memory signature = _createValidSignature(user1, ownerPrivateKey);
        
        // First claim should succeed
        world.claim(user1, signature);
        assertTrue(world.collected(user1));
        
        // Second claim should revert
        vm.expectRevert(abi.encodeWithSelector(SheepShootSheep.UserAlreadyClaimed.selector, user1));
        world.claim(user1, signature);
    }
    
    function test_RevertWhen_InvalidSignature_NotOwner() public {
        // Create signature with non-owner private key
        bytes memory invalidSignature = _createValidSignature(user1, nonOwnerPrivateKey);
        
        // Should revert with InvalidSignature
        vm.expectRevert(SheepShootSheep.InvalidSignature.selector);
        world.claim(user1, invalidSignature);
        
        // Check user is not marked as collected
        assertFalse(world.collected(user1));
    }
    
    function test_RevertWhen_InvalidSignature_WrongUser() public {
        // Create signature for user1 but try to use it for user2
        bytes memory signature = _createValidSignature(user1, ownerPrivateKey);
        
        // Should revert with InvalidSignature
        vm.expectRevert(SheepShootSheep.InvalidSignature.selector);
        world.claim(user2, signature);
        
        // Check user2 is not marked as collected
        assertFalse(world.collected(user2));
    }
    
    function test_RevertWhen_InvalidSignature_Malformed() public {
        // Create malformed signature
        bytes memory malformedSignature = "invalid";
        
        // Should revert with ECDSAInvalidSignatureLength(7) from OpenZeppelin ECDSA
        vm.expectRevert(abi.encodeWithSignature("ECDSAInvalidSignatureLength(uint256)", 7));
        world.claim(user1, malformedSignature);
        
        // Check user is not marked as collected
        assertFalse(world.collected(user1));
    }
    
    function test_RevertWhen_InvalidSignature_EmptySignature() public {
        // Create empty signature
        bytes memory emptySignature = "";
        
        // Should revert with ECDSAInvalidSignatureLength(0) from OpenZeppelin ECDSA
        vm.expectRevert(abi.encodeWithSignature("ECDSAInvalidSignatureLength(uint256)", 0));
        world.claim(user1, emptySignature);
        
        // Check user is not marked as collected
        assertFalse(world.collected(user1));
    }
    
    function test_ClaimForZeroAddress() public {
        // Create signature for zero address
        bytes memory signature = _createValidSignature(address(0), ownerPrivateKey);
        
        // Should succeed (no special handling for zero address)
        vm.expectEmit(true, false, false, false);
        emit ClaimSheepCannon(address(0));
        
        world.claim(address(0), signature);
        assertTrue(world.collected(address(0)));
    }
    
    function test_EIP712_DomainSeparator() public {
        // We can't directly access _domainSeparatorV4() since it's internal,
        // but we can verify it works correctly through signature verification
        bytes memory signature = _createValidSignature(user1, ownerPrivateKey);
        world.claim(user1, signature);
        assertTrue(world.collected(user1));
    }
    
    function test_CannotReuseSignature() public {
        // Create signature for user1
        bytes memory signature = _createValidSignature(user1, ownerPrivateKey);
        
        // First claim should succeed
        world.claim(user1, signature);
        assertTrue(world.collected(user1));
        
        // Try to reuse the same signature for user1 (should fail because already claimed)
        vm.expectRevert(abi.encodeWithSelector(SheepShootSheep.UserAlreadyClaimed.selector, user1));
        world.claim(user1, signature);
        
        // Try to use the signature for a different user (should fail because signature is for user1)
        vm.expectRevert(SheepShootSheep.InvalidSignature.selector);
        world.claim(user2, signature);
    }
    
    function testFuzz_ClaimWithValidSignature(address user) public {
        // Skip zero address and precompiled addresses to avoid potential issues
        vm.assume(user != address(0) && uint160(user) > 10);
        
        // Create valid signature
        bytes memory signature = _createValidSignature(user, ownerPrivateKey);
        
        // Should succeed
        world.claim(user, signature);
        assertTrue(world.collected(user));
    }
    
    function testFuzz_RevertWithInvalidSigner(address user, uint256 invalidPrivateKey) public {
        // Ensure private key is within valid secp256k1 range and not the owner's key
        uint256 maxPrivateKey = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140;
        vm.assume(invalidPrivateKey != ownerPrivateKey && invalidPrivateKey != 0 && invalidPrivateKey < maxPrivateKey);
        vm.assume(user != address(0));
        
        // Create signature with invalid private key
        bytes memory invalidSignature = _createValidSignature(user, invalidPrivateKey);
        
        // Should revert
        vm.expectRevert(SheepShootSheep.InvalidSignature.selector);
        world.claim(user, invalidSignature);
        
        // Check user is not marked as collected
        assertFalse(world.collected(user));
    }
    
    // Helper function to create valid EIP-712 signatures
    function _createValidSignature(address user, uint256 privateKey) internal view returns (bytes memory) {
        // Create the struct hash
        bytes32 structHash = keccak256(abi.encode(world.CLAIM_TYPEHASH(), user));
        
        // Create the domain separator
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("SheepShootSheep"),
                keccak256("1"),
                block.chainid,
                address(world)
            )
        );
        
        // Create the message hash
        bytes32 messageHash = keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
        
        // Sign the message hash
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, messageHash);
        
        // Return the signature
        return abi.encodePacked(r, s, v);
    }
}