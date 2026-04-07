use std::collections::HashMap;

use blake3::hash;
use prio::{
    codec::Encode,
    field::Field128,
    vdaf::{
        prio3::{Prio3PrepareShare, Prio3PrepareState},
        xof::{IntoFieldVec, Xof, XofShake128},
    },
};
use rand_core::RngCore;
use rayon::prelude::*;
use rs_merkle::{Hasher, MerkleTree};
use serde::{Deserialize, Serialize};

use crate::{
    prg, vec_add, vec_sub,
    vidpf::{self, VidpfKey},
    xor_in_place, xor_vec, MasticHistogram, HASH_SIZE,
};

#[derive(Clone)]
pub struct HashAlg {}

impl Hasher for HashAlg {
    type Hash = [u8; HASH_SIZE];

    fn hash(data: &[u8]) -> [u8; HASH_SIZE] {
        hash(data).as_bytes()[0..HASH_SIZE].try_into().unwrap()
    }
}

#[derive(Clone)]
struct TreeNode<Field128> {
    /// The binary path for this node of the tree.
    path: Vec<bool>,

    /// The value of the node.
    value: Vec<Field128>,

    /// The state of each client.
    key_states: Vec<vidpf::EvalState>,

    /// The value of each client.
    key_values: Vec<Vec<Field128>>,
}

unsafe impl<Field128> Send for TreeNode<Field128> {}
unsafe impl<Field128> Sync for TreeNode<Field128> {}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ReportShare {
    Mastic {
        nonce: [u8; 16],
        vidpf_key: VidpfKey,
        flp_proof_share: Vec<Field128>,
        flp_joint_rand_parts: [[u8; 16]; 2],
    },
    Prio3 {
        nonce: [u8; 16],
        public_share_bytes: Vec<u8>,
        input_share_bytes: Vec<u8>,
    },
}

impl ReportShare {
    /// Panics if the report share is not for Mastic.
    pub fn unwrap_vidpf_key(&self) -> &VidpfKey {
        match self {
            Self::Mastic {
                nonce: _,
                ref vidpf_key,
                flp_proof_share: _,
                flp_joint_rand_parts: _,
            } => vidpf_key,
            Self::Prio3 { .. } => panic!("tried to get VIDPF key from Prio3 report share"),
        }
    }

    /// Panics if the report share is not for Mastic.
    fn unwrap_flp_joint_rand_parts(&self) -> &[[u8; 16]; 2] {
        match self {
            Self::Mastic {
                nonce: _,
                vidpf_key: _,
                flp_proof_share: _,
                ref flp_joint_rand_parts,
            } => flp_joint_rand_parts,
            Self::Prio3 { .. } => {
                panic!("tried to get Mastic FLP joint rand parts from Prio3 report share")
            }
        }
    }

    /// Panics if the report share is not for Mastic.
    pub fn unwrap_flp_proof_share(&self) -> &[Field128] {
        match self {
            Self::Mastic {
                nonce: _,
                vidpf_key: _,
                ref flp_proof_share,
                flp_joint_rand_parts: _,
            } => flp_proof_share,
            Self::Prio3 { .. } => panic!("tried to get Mastic FLP share from Prio3 report share"),
        }
    }

    fn nonce(&self) -> &[u8; 16] {
        match self {
            Self::Mastic { nonce, .. } => nonce,
            Self::Prio3 { nonce, .. } => nonce,
        }
    }
}

#[derive(Clone)]
pub struct KeyCollection {
    /// The type of the FLP.
    pub mastic: MasticHistogram,

    /// The ID of the server (0 or 1).
    server_id: i8,

    /// Hamming radius used to aggregate neighboring prefixes.
    stage_bits: Vec<usize>,

    /// Hamming radii used to aggregate neighboring prefixes in each stage.
    hamming_radii: Vec<usize>,

    /// FLP verification key.
    pub verify_key: [u8; 16],

    /// The depth of the tree.
    depth: Option<usize>,

    /// The report shares of the clients. The first element of the tuple is whether the client is honest or
    /// not.
    pub report_shares: Vec<(bool, ReportShare)>,

    /// The current evaluations of the tree.
    frontier: Vec<TreeNode<Field128>>,

    /// The previous evaluations of the tree. This is used when we detect malicious activity.
    prev_frontier: Vec<TreeNode<Field128>>,

    /// The final VIDPF proofs of the clients.
    final_proofs: Vec<[u8; HASH_SIZE]>,

    pub attribute_based_metrics_state: HashMap<usize, Vec<Vec<Field128>>>,
    pub plain_metrics_state: HashMap<
        usize,
        (
            Prio3PrepareState<Field128, 16>,
            Prio3PrepareShare<Field128, 16>,
        ),
    >,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Result {
    /// The heavy-hitter path.
    pub path: Vec<bool>,

    /// The heavy-hitter value.
    pub value: Vec<Field128>,
}

impl KeyCollection {
    pub fn new(
        mastic: MasticHistogram,
        server_id: i8,
        _seed: &prg::PrgSeed,
        depth: Option<usize>,
        verify_key: [u8; 16],
        stage_bits: Vec<usize>,
        hamming_radii: Vec<usize>,
    ) -> KeyCollection {
        assert!(!stage_bits.is_empty());
        assert_eq!(stage_bits.len(), hamming_radii.len());
        if let Some(depth) = depth {
            assert_eq!(depth, stage_bits.iter().sum::<usize>());
        }

        KeyCollection {
            mastic,
            server_id,
            stage_bits,
            hamming_radii,
            verify_key,
            depth,
            report_shares: vec![],
            frontier: vec![],
            prev_frontier: vec![],
            final_proofs: vec![],
            attribute_based_metrics_state: HashMap::default(),
            plain_metrics_state: HashMap::default(),
        }
    }

    pub fn add_report_share(&mut self, report_share: ReportShare) {
        self.report_shares.push((true, report_share));
    }

    pub fn tree_init(&mut self) {
        let mut root = TreeNode::<Field128> {
            path: vec![],
            value: vec![Field128::from(0)],
            key_states: vec![],
            key_values: vec![],
        };

        for (_honest, report_share) in &self.report_shares {
            root.key_states
                .push(report_share.unwrap_vidpf_key().eval_init());
            root.key_values.push(vec![Field128::from(0)]);
        }

        self.frontier.clear();
        self.frontier.push(root);
    }

    fn make_tree_node(&self, parent: &TreeNode<Field128>, dir: bool) -> TreeNode<Field128> {
        let mut bit_str = crate::bits_to_bitstring(parent.path.as_slice());
        bit_str.push(if dir { '1' } else { '0' });

        let (key_states, key_values): (Vec<vidpf::EvalState>, Vec<Vec<Field128>>) = self
            .report_shares
            .par_iter()
            .enumerate()
            .map(|(i, report_share)| {
                report_share.1.unwrap_vidpf_key().eval_bit(
                    &parent.key_states[i],
                    dir,
                    &bit_str,
                    self.mastic.input_len(),
                )
            })
            .unzip();

        let mut child_val = vec![Field128::from(0); &self.mastic.input_len() + 1];
        key_values
            .iter()
            .zip(&self.report_shares)
            .filter(|&(_, report_share)| report_share.0)
            .for_each(|(v, _)| vec_add(&mut child_val, v));

        let mut child = TreeNode::<Field128> {
            path: parent.path.clone(),
            value: child_val,
            key_states,
            key_values,
        };

        child.path.push(dir);

        child
    }

    fn hamming_distance(lhs: &[bool], rhs: &[bool]) -> usize {
        debug_assert_eq!(lhs.len(), rhs.len());
        lhs.iter().zip(rhs.iter()).filter(|(l, r)| l != r).count()
    }

    fn stage_index_for_depth(&self, depth: usize) -> usize {
        let mut prefix = 0usize;
        for (stage_idx, bits) in self.stage_bits.iter().enumerate() {
            prefix += bits;
            if depth <= prefix {
                return stage_idx;
            }
        }
        self.stage_bits.len() - 1
    }

    fn stage_info_for_depth(&self, depth: usize) -> (usize, usize, usize) {
        let stage_idx = self.stage_index_for_depth(depth);
        let stage_start = self.stage_bits[..stage_idx].iter().sum();
        let hamming_radius = self.hamming_radii[stage_idx];
        (stage_idx, stage_start, hamming_radius)
    }

    fn aggregate_frontier_values(&self, frontier: &[TreeNode<Field128>]) -> Vec<Vec<Field128>> {
        let depth = frontier.first().map(|node| node.path.len()).unwrap_or(0);
        let (_, stage_start, hamming_radius) = self.stage_info_for_depth(depth);

        frontier
            .par_iter()
            .map(|node| {
                let mut aggregated = vec![Field128::from(0); self.mastic.input_len() + 1];
                let node_suffix = &node.path[stage_start..];
                let node_prefix = &node.path[..stage_start];
                for other in frontier {
                    if other.path[..stage_start] != *node_prefix {
                        continue;
                    }
                    let other_suffix = &other.path[stage_start..];
                    if Self::hamming_distance(node_suffix, other_suffix) <= hamming_radius {
                        vec_add(&mut aggregated, &other.value);
                    }
                }
                aggregated
            })
            .collect::<Vec<_>>()
    }

    pub fn run_flp_queries(&mut self, start: usize, end: usize) -> Vec<Vec<Field128>> {
        let level = self.frontier[0].path.len();
        assert_eq!(level, 0);

        // Should only have the root node.
        debug_assert_eq!(self.frontier.len(), 1);

        let node_left = self.make_tree_node(&self.frontier[0], false);
        let node_right = self.make_tree_node(&self.frontier[0], true);
        debug_assert_eq!(
            self.frontier[0].key_values.len(),
            node_left.key_values.len()
        );

        // Compute the FLP Proof Shares for all the clients.
        self.frontier[0]
            .key_values
            .par_iter()
            .enumerate()
            .filter(|(client_index, _)| *client_index >= start && *client_index < end)
            .map(|(client_index, _)| {
                let y_p0 = &node_left.key_values[client_index];
                let y_p1 = &node_right.key_values[client_index];

                let mut beta_share = vec![Field128::from(0); self.mastic.input_len()];
                vec_add(&mut beta_share, y_p0);
                vec_add(&mut beta_share, y_p1);

                let flp_proof_share = &self.report_shares[client_index].1.unwrap_flp_proof_share();
                let query_rand = self.flp_query_rand(client_index);
                let joint_rand = self.flp_joint_rand(client_index);

                // Compute the flp_verifier_share.
                self.mastic
                    .query(&beta_share, flp_proof_share, &query_rand, &joint_rand, 2)
                    .unwrap()
            })
            .collect::<Vec<_>>()
    }

    /// Compute joint randomness for FLP evaluation.
    ///
    /// NOTE This does not match the spec and is not secure. In particular, a malicious client can
    /// pick joint randomness that it knows the circuit will verify. Preventing this requires a bit
    /// more computation and communication overhead: each aggregator is supposed to derive the
    /// correct joint randomness part from its input share and send it to the other so that they
    /// can check if the advertised parts were actually computed correctly.
    pub fn flp_joint_rand(&self, client_index: usize) -> Vec<Field128> {
        let mut jr_parts = *self.report_shares[client_index]
            .1
            .unwrap_flp_joint_rand_parts();
        if self.server_id == 0 {
            let mut jr_part_xof = XofShake128::init(
                &self.report_shares[client_index]
                    .1
                    .unwrap_vidpf_key()
                    .get_root_seed()
                    .key,
                &[0u8; 16],
            );
            jr_part_xof.update(&[0]); // Aggregator ID
            jr_part_xof.update(self.report_shares[client_index].1.nonce());
            jr_part_xof.into_seed_stream().fill_bytes(&mut jr_parts[0]);
        } else {
            let mut jr_part_xof = XofShake128::init(
                &self.report_shares[client_index]
                    .1
                    .unwrap_vidpf_key()
                    .get_root_seed()
                    .key,
                &[0u8; 16],
            );
            jr_part_xof.update(&[1]); // Aggregator ID
            jr_part_xof.update(self.report_shares[client_index].1.nonce());
            jr_part_xof.into_seed_stream().fill_bytes(&mut jr_parts[1]);
        }

        let joint_rand_xof = XofShake128::init(&jr_parts[0], &jr_parts[1]);
        let joint_rand: Vec<Field128> = joint_rand_xof
            .into_seed_stream()
            .into_field_vec(self.mastic.joint_rand_len());
        joint_rand
    }

    /// Compute the query randomness for FLP evaluation.
    pub fn flp_query_rand(&self, client_index: usize) -> Vec<Field128> {
        let query_rand_xof =
            XofShake128::init(&self.verify_key, self.report_shares[client_index].1.nonce());
        let query_rand: Vec<Field128> = query_rand_xof
            .clone()
            .into_seed_stream()
            .into_field_vec(self.mastic.query_rand_len());
        query_rand
    }

    pub fn tree_crawl(
        &mut self,
        mut split_by: usize,
        malicious: &Vec<usize>,
        is_last: bool,
    ) -> (Vec<Vec<Field128>>, Vec<Vec<u8>>, Vec<usize>) {
        if !malicious.is_empty() {
            println!("Malicious is not empty!!");

            if is_last {
                for &malicious_client in malicious {
                    self.report_shares[malicious_client].0 = false;
                    println!("Removing malicious client {}.", malicious_client);
                }
            }
            self.frontier = self.prev_frontier.clone();
        }

        let level = self.frontier[0].path.len();
        debug_assert!(level < self.depth.unwrap());

        let next_frontier = self
            .frontier
            .par_iter()
            .flat_map(|node| {
                assert!(node.path.len() <= self.depth.unwrap());
                let child_0 = self.make_tree_node(node, false);
                let child_1 = self.make_tree_node(node, true);

                vec![child_0, child_1]
            })
            .collect::<Vec<TreeNode<Field128>>>();

        // These are the fuzzy-aggregated evaluations for the next frontier.
        let cnt_values = self.aggregate_frontier_values(&next_frontier);

        // For all prefixes, compute the checks for each client.
        let all_y_checks = self
            .frontier
            .par_iter()
            .enumerate()
            .map(|(prefix_index, node)| {
                let node_left = &next_frontier[2 * prefix_index];
                let node_right = &next_frontier[2 * prefix_index + 1];

                debug_assert_eq!(node.key_values.len(), node_left.key_values.len());
                debug_assert_eq!(node.key_values.len(), node_right.key_values.len());

                // For one prefix for all the clients.
                node.key_values
                    .par_iter()
                    .enumerate()
                    .map(|(client_index, y_p)| {
                        let y_p0 = &node_left.key_values[client_index];
                        let y_p1 = &node_right.key_values[client_index];

                        let mut value_check = vec![Field128::from(0); &self.mastic.input_len() + 1];
                        if level == 0 {
                            // (1 - server_id) + (-1)^server_id * (- y^{p||0} - y^{p||1})
                            if self.server_id == 0 {
                                vec_add(
                                    &mut value_check,
                                    &vec![Field128::from(1); &self.mastic.input_len() + 1],
                                );
                                vec_sub(&mut value_check, y_p0);
                                vec_sub(&mut value_check, y_p1);
                            } else {
                                vec_add(&mut value_check, y_p0);
                                vec_add(&mut value_check, y_p1);
                            }
                        } else {
                            // (-1)^server_id * (y^{p} - y^{p||0} - y^{p||1})
                            if self.server_id == 0 {
                                vec_add(&mut value_check, y_p);
                                vec_sub(&mut value_check, y_p0);
                                vec_sub(&mut value_check, y_p1);
                            } else {
                                vec_add(&mut value_check, y_p0);
                                vec_add(&mut value_check, y_p1);
                                vec_sub(&mut value_check, y_p);
                            }
                        }

                        value_check
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();

        let combined_hashes = self
            .report_shares
            .par_iter()
            .enumerate()
            .filter(|(_, report_share)| report_share.0)
            .map(|(client_index, _)| {
                // Combine the multiple proofs that each client has for each prefix into a single
                // proof for each client.
                let mut proof = [0u8; HASH_SIZE];
                next_frontier.iter().for_each(|node| {
                    xor_in_place(&mut proof, &node.key_states[client_index].proof);
                });

                // Combine all the checks that each client has for each prefix into a single check
                // for each client.
                let mut check = [0u8; 8];
                all_y_checks.iter().for_each(|checks_for_prefix| {
                    if level == 0 {
                        xor_in_place(
                            &mut check,
                            &checks_for_prefix[client_index][self.mastic.input_len()].get_encoded(),
                        );
                    } else {
                        for i in 0..self.mastic.input_len() {
                            xor_in_place(
                                &mut check,
                                &checks_for_prefix[client_index][i].get_encoded(),
                            );
                        }
                    }
                });

                xor_vec(
                    &proof,
                    hash(&check).as_bytes()[0..HASH_SIZE].try_into().unwrap(),
                )
                .try_into()
                .unwrap()
            })
            .collect::<Vec<[u8; HASH_SIZE]>>();
        debug_assert_eq!(
            self.report_shares
                .iter()
                .filter(|&report_share| report_share.0)
                .count(),
            combined_hashes.len()
        );

        // Compute the Merkle tree based on y_checks for each client and the proofs.
        // If we are at the last level, we only need to compute the root as the malicious clients
        // have already been removed.
        if is_last {
            split_by = 1
        };
        let num_leaves = 1 << (combined_hashes.len() as f32).log2().ceil() as usize;
        let chunk_sz = num_leaves / split_by;
        let chunks_list = combined_hashes.chunks(chunk_sz).collect::<Vec<_>>();

        let mut mtree_roots = vec![];
        let mut mtree_indices = vec![];
        if split_by == 1 {
            let mt = MerkleTree::<HashAlg>::from_leaves(chunks_list[0]);
            let root = mt.root().unwrap();
            mtree_roots.push(root.to_vec());
            mtree_indices.push(0);
        } else {
            for &i in malicious {
                let mt_left = MerkleTree::<HashAlg>::from_leaves(chunks_list[i * 2]);
                let root_left = mt_left.root().unwrap();
                mtree_roots.push(root_left.to_vec());
                mtree_indices.push(i * 2);

                if i * 2 + 1 >= chunks_list.len() {
                    continue;
                }
                let mt_right = MerkleTree::<HashAlg>::from_leaves(chunks_list[i * 2 + 1]);
                let root_right = mt_right.root().unwrap();
                mtree_roots.push(root_right.to_vec());
                mtree_indices.push(i * 2 + 1);
            }
        }

        self.prev_frontier = self.frontier.clone();
        self.frontier = next_frontier;

        (cnt_values, mtree_roots, mtree_indices)
    }

    pub fn tree_crawl_last(&mut self) -> Vec<Vec<Field128>> {
        let next_frontier = self
            .frontier
            .par_iter()
            .flat_map(|node| {
                // assert!(node.path.len() <= self.depth);
                let child_0 = self.make_tree_node(node, false);
                let child_1 = self.make_tree_node(node, true);

                vec![child_0, child_1]
            })
            .collect::<Vec<TreeNode<Field128>>>();

        let cnt_values = self.aggregate_frontier_values(&next_frontier);

        self.final_proofs = self
            .report_shares
            .par_iter()
            .enumerate()
            .filter(|(_, report_share)| report_share.0) // If the client is honest.
            .map(|(proof_index, _)| {
                let mut proof = [0u8; HASH_SIZE];
                next_frontier.iter().for_each(|node| {
                    xor_in_place(&mut proof, &node.key_states[proof_index].proof);
                });

                proof
            })
            .collect::<Vec<_>>();
        self.frontier = next_frontier;
        cnt_values
    }

    pub fn get_proofs(&self, start: usize, end: usize) -> Vec<[u8; HASH_SIZE]> {
        let mut proofs = Vec::new();
        if end > start && end <= self.final_proofs.len() {
            proofs.extend_from_slice(&self.final_proofs[start..end]);
        }

        proofs
    }

    pub fn tree_prune(&mut self, alive_vals: &[bool]) {
        assert_eq!(alive_vals.len(), self.frontier.len());

        // Remove from back to front to preserve indices
        for i in (0..alive_vals.len()).rev() {
            if !alive_vals[i] {
                self.frontier.remove(i);
            }
        }
    }

    /// Remove the malicious clients (i.e., the clients whose the FLP was not successful) from the
    /// key collection.
    pub fn apply_flp_results(&mut self, keep: &[bool]) {
        assert_eq!(keep.len(), self.report_shares.len());

        // Remove keys for which the FLP did not verify successfully.
        for (i, alive) in keep.iter().enumerate() {
            if !alive {
                self.report_shares[i].0 = false;
                println!("Removing malicious client {}.", i);
            }
        }
    }

    /// Keep only heavy-hitter values. Note that we perform the pruning based on the last element
    /// (i.e., the counter) as the previous elements are parts of \beta.
    pub fn keep_values(
        input_len: usize,
        threshold: u64,
        cnt_values_0: &[Vec<Field128>],
        cnt_values_1: &[Vec<Field128>],
    ) -> Vec<bool> {
        cnt_values_0
            .par_iter()
            .zip(cnt_values_1.par_iter())
            .map(|(value_0, value_1)| {
                let v = value_0[input_len] + value_1[input_len];

                u128::from(v) as u64 >= threshold
            })
            .collect::<Vec<_>>()
    }

    pub fn final_shares(&self) -> Vec<Result> {
        let aggregated_values = self.aggregate_frontier_values(&self.frontier);

        self.frontier
            .par_iter()
            .zip(aggregated_values.par_iter())
            .map(|(n, value): (&TreeNode<Field128>, &Vec<Field128>)| Result {
                path: n.path.clone(),
                value: value.clone(),
            })
            .collect::<Vec<_>>()
    }

    // Reconstruct counters based on shares
    pub fn final_values(
        input_len: usize,
        results_0: &[Result],
        results_1: &[Result],
    ) -> Vec<Result> {
        assert_eq!(results_0.len(), results_1.len());

        results_0
            .par_iter()
            .zip(results_1.par_iter())
            .map(|(r0, r1)| {
                assert_eq!(r0.path, r1.path);

                let mut v = vec![Field128::from(0); input_len + 1];
                vec_add(&mut v, &r0.value);
                vec_add(&mut v, &r1.value);

                Result {
                    path: r0.path.clone(),
                    value: v,
                }
            })
            .filter(|result| result.value[input_len] > Field128::from(0))
            .collect::<Vec<_>>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_frontier_values_uses_hamming_radius() {
        let mastic = crate::Mastic::new_histogram(4).unwrap();
        let seed = crate::prg::PrgSeed::random();
        let collection = KeyCollection::new(mastic, 0, &seed, Some(2), [0u8; 16], vec![2], vec![1]);
        let value_len = collection.mastic.input_len() + 1;

        let make_value = |count: u128| {
            let mut value = vec![Field128::from(0); value_len];
            value[value_len - 1] = Field128::from(count);
            value
        };

        let frontier = vec![
            TreeNode {
                path: vec![false, false],
                value: make_value(1),
                key_states: vec![],
                key_values: vec![],
            },
            TreeNode {
                path: vec![false, true],
                value: make_value(2),
                key_states: vec![],
                key_values: vec![],
            },
            TreeNode {
                path: vec![true, false],
                value: make_value(4),
                key_states: vec![],
                key_values: vec![],
            },
        ];

        let aggregated = collection.aggregate_frontier_values(&frontier);

        let mut expected_0 = vec![Field128::from(0); value_len];
        expected_0[value_len - 1] = Field128::from(7);
        let mut expected_1 = vec![Field128::from(0); value_len];
        expected_1[value_len - 1] = Field128::from(3);
        let mut expected_2 = vec![Field128::from(0); value_len];
        expected_2[value_len - 1] = Field128::from(5);

        assert_eq!(aggregated, vec![expected_0, expected_1, expected_2]);
    }

    #[test]
    fn aggregate_frontier_values_respects_stage_prefix() {
        let mastic = crate::Mastic::new_histogram(4).unwrap();
        let seed = crate::prg::PrgSeed::random();
        let collection = KeyCollection::new(
            mastic,
            0,
            &seed,
            Some(2),
            [0u8; 16],
            vec![1, 1],
            vec![1, 1],
        );
        let value_len = collection.mastic.input_len() + 1;

        let make_value = |count: u128| {
            let mut value = vec![Field128::from(0); value_len];
            value[value_len - 1] = Field128::from(count);
            value
        };

        let frontier = vec![
            TreeNode {
                path: vec![false, false],
                value: make_value(1),
                key_states: vec![],
                key_values: vec![],
            },
            TreeNode {
                path: vec![false, true],
                value: make_value(2),
                key_states: vec![],
                key_values: vec![],
            },
            TreeNode {
                path: vec![true, false],
                value: make_value(4),
                key_states: vec![],
                key_values: vec![],
            },
        ];

        let aggregated = collection.aggregate_frontier_values(&frontier);

        let mut expected_0 = vec![Field128::from(0); value_len];
        expected_0[value_len - 1] = Field128::from(3);
        let mut expected_1 = vec![Field128::from(0); value_len];
        expected_1[value_len - 1] = Field128::from(3);
        let mut expected_2 = vec![Field128::from(0); value_len];
        expected_2[value_len - 1] = Field128::from(4);

        assert_eq!(aggregated, vec![expected_0, expected_1, expected_2]);
    }
}
