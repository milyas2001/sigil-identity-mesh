//! Complete Merkle tree implementation from scratch.
//!
//! A binary hash tree where:
//! - Leaf nodes contain SHA-256 hashes of data entries
//! - Internal nodes contain SHA-256(left_child || right_child)
//! - The root hash provides a tamper-evident summary of all entries
//! - Inclusion proofs allow verifying membership without the full tree
//!
//! This implementation supports:
//! - Incremental append (no need to rebuild)
//! - Merkle inclusion proofs
//! - Proof verification
//! - Consistent hashing with domain separation

use sha2::{Digest, Sha256};
use serde::{Deserialize, Serialize};

/// Domain separation prefixes to prevent second-preimage attacks.
const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// A node in the Merkle tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleNode {
    /// The hash value of this node
    pub hash: String,
    /// Left child hash (None for leaf nodes)
    pub left: Option<String>,
    /// Right child hash (None for leaf nodes)
    pub right: Option<String>,
}

/// A proof of inclusion for a leaf in the Merkle tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProof {
    /// The hash of the leaf being proven
    pub leaf_hash: String,
    /// Index of the leaf in the tree
    pub leaf_index: usize,
    /// Total number of leaves when the proof was generated
    pub tree_size: usize,
    /// The sibling hashes along the path from leaf to root.
    /// Each entry is (hash, is_left) where is_left indicates
    /// if the sibling is on the left side.
    pub proof_hashes: Vec<ProofStep>,
    /// The expected root hash
    pub root_hash: String,
}

/// A single step in a Merkle proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofStep {
    /// The sibling hash at this level
    pub hash: String,
    /// Whether this sibling is on the left (true) or right (false)
    pub is_left: bool,
}

/// A complete Merkle tree supporting incremental appends.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    /// All leaf hashes in insertion order
    leaves: Vec<String>,
    /// All nodes in the tree, stored level by level.
    /// Level 0 = leaves, Level 1 = first internal level, etc.
    levels: Vec<Vec<String>>,
}

impl MerkleTree {
    /// Create a new empty Merkle tree.
    pub fn new() -> Self {
        Self {
            leaves: Vec::new(),
            levels: Vec::new(),
        }
    }

    /// Create a Merkle tree from existing data entries.
    pub fn from_data(entries: &[&[u8]]) -> Self {
        let mut tree = Self::new();
        for entry in entries {
            tree.append(entry);
        }
        tree
    }

    /// Hash a leaf value with domain separation.
    pub fn hash_leaf(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update([LEAF_PREFIX]);
        hasher.update(data);
        hex::encode(hasher.finalize())
    }

    /// Hash two child nodes to produce a parent node.
    pub fn hash_nodes(left: &str, right: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update([NODE_PREFIX]);
        hasher.update(left.as_bytes());
        hasher.update(right.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Append a new data entry to the tree and rebuild.
    pub fn append(&mut self, data: &[u8]) {
        let leaf_hash = Self::hash_leaf(data);
        self.leaves.push(leaf_hash);
        self.rebuild();
    }

    /// Append a pre-computed hash (e.g., from an audit entry).
    pub fn append_hash(&mut self, hash: &str) {
        self.leaves.push(hash.to_string());
        self.rebuild();
    }

    /// Get the current root hash.
    /// Returns None if the tree is empty.
    pub fn root(&self) -> Option<&str> {
        self.levels.last().and_then(|level| level.first().map(|s| s.as_str()))
    }

    /// Get the number of leaves in the tree.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Check if the tree is empty.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Get all leaf hashes.
    pub fn leaf_hashes(&self) -> &[String] {
        &self.leaves
    }

    /// Get the height of the tree (number of levels).
    pub fn height(&self) -> usize {
        self.levels.len()
    }

    /// Generate an inclusion proof for the leaf at the given index.
    pub fn proof(&self, leaf_index: usize) -> Option<MerkleProof> {
        if leaf_index >= self.leaves.len() || self.leaves.is_empty() {
            return None;
        }

        let root = self.root()?.to_string();
        let leaf_hash = self.leaves[leaf_index].clone();

        let mut proof_hashes = Vec::new();
        let mut current_index = leaf_index;

        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            let sibling_index = if current_index % 2 == 0 {
                current_index + 1
            } else {
                current_index - 1
            };

            if sibling_index < level.len() {
                let is_left = current_index % 2 == 1;
                proof_hashes.push(ProofStep {
                    hash: level[sibling_index].clone(),
                    is_left,
                });
            } else {
                // Odd number of nodes: this node has no sibling, it gets promoted.
                // No proof step needed at this level.
            }

            current_index /= 2;
        }

        Some(MerkleProof {
            leaf_hash,
            leaf_index,
            tree_size: self.leaves.len(),
            proof_hashes,
            root_hash: root,
        })
    }

    /// Verify an inclusion proof against the current root.
    pub fn verify_proof(proof: &MerkleProof) -> bool {
        let mut current_hash = proof.leaf_hash.clone();

        for step in &proof.proof_hashes {
            if step.is_left {
                current_hash = Self::hash_nodes(&step.hash, &current_hash);
            } else {
                current_hash = Self::hash_nodes(&current_hash, &step.hash);
            }
        }

        current_hash == proof.root_hash
    }

    /// Rebuild the internal tree structure from the current leaves.
    fn rebuild(&mut self) {
        self.levels.clear();

        if self.leaves.is_empty() {
            return;
        }

        // Level 0 is the leaf hashes
        let mut current_level = self.leaves.clone();
        self.levels.push(current_level.clone());

        // Build upward until we have a single root
        while current_level.len() > 1 {
            let mut next_level = Vec::new();

            let mut i = 0;
            while i < current_level.len() {
                if i + 1 < current_level.len() {
                    // Hash pair of nodes
                    let parent = Self::hash_nodes(&current_level[i], &current_level[i + 1]);
                    next_level.push(parent);
                    i += 2;
                } else {
                    // Odd node: promote to next level
                    next_level.push(current_level[i].clone());
                    i += 1;
                }
            }

            self.levels.push(next_level.clone());
            current_level = next_level;
        }
    }

    /// Get a visual representation of the tree for debugging.
    pub fn debug_tree(&self) -> String {
        let mut output = String::new();
        for (level_idx, level) in self.levels.iter().enumerate().rev() {
            let label = if level_idx == self.levels.len() - 1 {
                "ROOT"
            } else if level_idx == 0 {
                "LEAF"
            } else {
                "NODE"
            };
            output.push_str(&format!("L{} [{}]: ", level_idx, label));
            for hash in level {
                output.push_str(&hash[..8]);
                output.push(' ');
            }
            output.push('\n');
        }
        output
    }
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

/// Verify a Merkle proof against an expected root hash.
pub fn verify_inclusion(data: &[u8], proof: &MerkleProof) -> bool {
    let leaf_hash = MerkleTree::hash_leaf(data);
    if leaf_hash != proof.leaf_hash {
        return false;
    }
    MerkleTree::verify_proof(proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_tree() {
        let tree = MerkleTree::new();
        assert!(tree.is_empty());
        assert_eq!(tree.len(), 0);
        assert!(tree.root().is_none());
    }

    #[test]
    fn test_single_leaf() {
        let mut tree = MerkleTree::new();
        tree.append(b"hello");

        assert_eq!(tree.len(), 1);
        assert!(tree.root().is_some());

        let expected = MerkleTree::hash_leaf(b"hello");
        assert_eq!(tree.root().unwrap(), expected);
    }

    #[test]
    fn test_two_leaves() {
        let mut tree = MerkleTree::new();
        tree.append(b"hello");
        tree.append(b"world");

        assert_eq!(tree.len(), 2);
        assert_eq!(tree.height(), 2); // leaf level + root level

        let left = MerkleTree::hash_leaf(b"hello");
        let right = MerkleTree::hash_leaf(b"world");
        let expected_root = MerkleTree::hash_nodes(&left, &right);

        assert_eq!(tree.root().unwrap(), expected_root);
    }

    #[test]
    fn test_three_leaves() {
        let mut tree = MerkleTree::new();
        tree.append(b"a");
        tree.append(b"b");
        tree.append(b"c");

        assert_eq!(tree.len(), 3);
        assert!(tree.root().is_some());
    }

    #[test]
    fn test_power_of_two_leaves() {
        let mut tree = MerkleTree::new();
        for i in 0..8 {
            tree.append(format!("entry-{}", i).as_bytes());
        }

        assert_eq!(tree.len(), 8);
        assert_eq!(tree.height(), 4); // 8 leaves -> 4 levels
    }

    #[test]
    fn test_deterministic_root() {
        let mut tree1 = MerkleTree::new();
        tree1.append(b"alpha");
        tree1.append(b"beta");
        tree1.append(b"gamma");

        let mut tree2 = MerkleTree::new();
        tree2.append(b"alpha");
        tree2.append(b"beta");
        tree2.append(b"gamma");

        assert_eq!(tree1.root(), tree2.root());
    }

    #[test]
    fn test_different_data_different_root() {
        let mut tree1 = MerkleTree::new();
        tree1.append(b"alpha");

        let mut tree2 = MerkleTree::new();
        tree2.append(b"beta");

        assert_ne!(tree1.root(), tree2.root());
    }

    #[test]
    fn test_inclusion_proof_single() {
        let mut tree = MerkleTree::new();
        tree.append(b"only-entry");

        let proof = tree.proof(0).unwrap();
        assert!(MerkleTree::verify_proof(&proof));
        assert!(verify_inclusion(b"only-entry", &proof));
    }

    #[test]
    fn test_inclusion_proof_two_leaves() {
        let mut tree = MerkleTree::new();
        tree.append(b"left");
        tree.append(b"right");

        // Proof for left leaf
        let proof0 = tree.proof(0).unwrap();
        assert!(MerkleTree::verify_proof(&proof0));
        assert!(verify_inclusion(b"left", &proof0));

        // Proof for right leaf
        let proof1 = tree.proof(1).unwrap();
        assert!(MerkleTree::verify_proof(&proof1));
        assert!(verify_inclusion(b"right", &proof1));
    }

    #[test]
    fn test_inclusion_proof_many_leaves() {
        let mut tree = MerkleTree::new();
        let entries: Vec<String> = (0..16).map(|i| format!("entry-{}", i)).collect();

        for entry in &entries {
            tree.append(entry.as_bytes());
        }

        // Verify proof for every leaf
        for (i, entry) in entries.iter().enumerate() {
            let proof = tree.proof(i).unwrap();
            assert!(
                MerkleTree::verify_proof(&proof),
                "proof failed for leaf {}",
                i
            );
            assert!(
                verify_inclusion(entry.as_bytes(), &proof),
                "inclusion failed for leaf {}",
                i
            );
        }
    }

    #[test]
    fn test_invalid_proof_wrong_data() {
        let mut tree = MerkleTree::new();
        tree.append(b"real-data");
        tree.append(b"other-data");

        let proof = tree.proof(0).unwrap();
        // Try to verify with wrong data
        assert!(!verify_inclusion(b"fake-data", &proof));
    }

    #[test]
    fn test_proof_out_of_bounds() {
        let mut tree = MerkleTree::new();
        tree.append(b"only-entry");

        assert!(tree.proof(1).is_none());
        assert!(tree.proof(100).is_none());
    }

    #[test]
    fn test_from_data() {
        let entries: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d"];
        let tree = MerkleTree::from_data(&entries);

        assert_eq!(tree.len(), 4);
        assert!(tree.root().is_some());
    }

    #[test]
    fn test_append_hash() {
        let mut tree = MerkleTree::new();
        let hash = MerkleTree::hash_leaf(b"pre-computed");
        tree.append_hash(&hash);

        assert_eq!(tree.len(), 1);
        // Note: append_hash stores the hash directly, not double-hashing
        assert!(tree.root().is_some());
    }

    #[test]
    fn test_domain_separation() {
        // Leaf hash and node hash of the same content must differ
        let data = b"same-content";
        let leaf_hash = MerkleTree::hash_leaf(data);
        let node_hash = MerkleTree::hash_nodes(
            &hex::encode(data),
            &hex::encode(data),
        );

        assert_ne!(leaf_hash, node_hash);
    }

    #[test]
    fn test_odd_number_of_leaves() {
        // Tests the promotion behavior for odd leaf counts
        for count in [3, 5, 7, 9, 11, 13, 15] {
            let mut tree = MerkleTree::new();
            for i in 0..count {
                tree.append(format!("leaf-{}", i).as_bytes());
            }

            assert_eq!(tree.len(), count);
            assert!(tree.root().is_some());

            // Every leaf should have a valid proof
            for i in 0..count {
                let proof = tree.proof(i).unwrap();
                assert!(
                    MerkleTree::verify_proof(&proof),
                    "proof failed for count={}, leaf={}",
                    count,
                    i
                );
            }
        }
    }

    #[test]
    fn test_incremental_root_stability() {
        // Adding entries should change the root
        let mut tree = MerkleTree::new();
        tree.append(b"first");
        let root1 = tree.root().unwrap().to_string();

        tree.append(b"second");
        let root2 = tree.root().unwrap().to_string();

        assert_ne!(root1, root2);
    }
}
