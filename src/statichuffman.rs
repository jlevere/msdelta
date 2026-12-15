//! Length-limited Huffman code lengths as UpdateCompression.dll computes them for its static codes
//! (`statichuffman::PackageMergeCalculator`, 0x180031b00 ff.): symbols sorted stably by weight
//! (`SortByWeights` is a bubble sort), weights scaled to `u64::MAX / (n * max_len)` (`CreatePackages`),
//! zero weights count as 1 (`Calculate` passes `false`), then package-merge.

/// Which item goes first when a package and a leaf have the same weight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TieRule {
    // Kept for the comparison test against the package-first rule.
    #[cfg_attr(not(test), allow(dead_code))]
    LeafFirst,
    PackageFirst,
}

pub(crate) const TIE_RULE: TieRule = TieRule::PackageFirst;

#[derive(Clone, Copy)]
enum Item {
    Leaf(usize),
    Pkg(usize, usize), // indexes into the previous level's list
}

pub(crate) fn package_merge_lengths(weights: &[u64], max_len: u8, tie: TieRule) -> Vec<u8> {
    let n = weights.len();
    let mut lengths = vec![0u8; n];
    if n == 0 {
        return lengths;
    }
    // stable ascending order by weight (bubble sort with strict "<" swaps)
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| weights[i]);
    if n == 1 {
        lengths[order[0]] = 1;
        return lengths;
    }
    let l = max_len as u64;
    let scale = u64::MAX / (n as u64 * l);
    let maxw = weights[order[n - 1]].max(1);
    let (mul, div) = if scale < maxw {
        (1u64, (maxw - 1) / scale + 1)
    } else {
        (scale / maxw, 1u64)
    };
    let w: Vec<u128> = order
        .iter()
        .map(|&i| {
            let v = (weights[i] as u128 * mul as u128) / div as u128;
            if v == 0 {
                1
            } else {
                v
            }
        })
        .collect();
    // levels: list of (weight, item)
    let leaves: Vec<(u128, Item)> = (0..n).map(|k| (w[k], Item::Leaf(k))).collect();
    let mut levels: Vec<Vec<(u128, Item)>> = vec![leaves.clone()];
    for _ in 1..max_len {
        let prev = levels.last().unwrap();
        let pkgs: Vec<(u128, Item)> = (0..prev.len() / 2)
            .map(|j| {
                (
                    prev[2 * j].0 + prev[2 * j + 1].0,
                    Item::Pkg(2 * j, 2 * j + 1),
                )
            })
            .collect();
        let mut merged = Vec::with_capacity(leaves.len() + pkgs.len());
        let (mut a, mut b) = (0usize, 0usize);
        while a < leaves.len() || b < pkgs.len() {
            let take_leaf = if a == leaves.len() {
                false
            } else if b == pkgs.len() {
                true
            } else {
                match tie {
                    TieRule::LeafFirst => leaves[a].0 <= pkgs[b].0,
                    TieRule::PackageFirst => leaves[a].0 < pkgs[b].0,
                }
            };
            if take_leaf {
                merged.push(leaves[a]);
                a += 1;
            } else {
                merged.push(pkgs[b]);
                b += 1;
            }
        }
        levels.push(merged);
    }
    // the first 2n-2 items of the last level; each leaf occurrence adds one to its length
    let mut counts = vec![0u8; n];
    let top = levels.len() - 1;
    let mut stack: Vec<(usize, usize)> = (0..2 * n - 2).map(|i| (top, i)).collect();
    while let Some((lv, i)) = stack.pop() {
        match levels[lv][i].1 {
            Item::Leaf(k) => counts[k] += 1,
            Item::Pkg(x, y) => {
                stack.push((lv - 1, x));
                stack.push((lv - 1, y));
            }
        }
    }
    for (rank, &sym) in order.iter().enumerate() {
        lengths[sym] = counts[rank];
    }
    lengths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_are_a_complete_code() {
        let w: Vec<u64> = (0..252u64).map(|i| (i * 37) % 11).collect();
        for tie in [TieRule::LeafFirst, TieRule::PackageFirst] {
            let l = package_merge_lengths(&w, 16, tie);
            let kraft: f64 = l.iter().map(|&x| 2f64.powi(-(x as i32))).sum();
            assert!((kraft - 1.0).abs() < 1e-9, "{tie:?}: kraft {kraft}");
            assert!(l.iter().all(|&x| (1..=16).contains(&x)));
        }
    }
}
