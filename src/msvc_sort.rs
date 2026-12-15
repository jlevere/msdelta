//! `std::sort` of Microsoft's STL (introsort: insertion sort up to 32 elements, Tukey's ninther /
//! median-of-three, three-way partition by pivot, heap sort when the depth budget runs out), ported
//! literally from microsoft/STL `stl/inc/algorithm` (`_Sort_unchecked`, `_Partition_by_median_guess_unchecked`,
//! `_Partition_by_pivot_unchecked`, `_Guess_median_unchecked`, `_Med3_unchecked`, `_Insertion_sort_unchecked`,
//! `_Make_heap_unchecked`, `_Pop_heap_hole_by_index`, `_Push_heap_by_index`, `_Sort_heap_unchecked`).
//!
//! The sort is not stable; which of several equal elements ends up first depends on exactly this
//! algorithm. UpdateCompression.dll sorts the copy hints of a reverse delta with it
//! (`_Sort_unchecked<source_range_copy_hint*>` 0x1800374c0, ordered by source offset only).

const ISORT_MAX: usize = 32;

pub fn sort<T: Copy>(v: &mut [T], less: &impl Fn(&T, &T) -> bool) {
    let n = v.len();
    sort_unchecked(v, 0, n, n as isize, less);
}

fn sort_unchecked<T: Copy>(
    v: &mut [T],
    mut first: usize,
    mut last: usize,
    mut ideal: isize,
    less: &impl Fn(&T, &T) -> bool,
) {
    loop {
        if last - first <= ISORT_MAX {
            insertion_sort(v, first, last, less);
            return;
        }
        if ideal <= 0 {
            make_heap(v, first, last, less);
            sort_heap(v, first, last, less);
            return;
        }
        let (mf, ml) = partition_by_median_guess(v, first, last, less);
        ideal = (ideal >> 1) + (ideal >> 2);
        if mf - first < last - ml {
            sort_unchecked(v, first, mf, ideal, less);
            first = ml;
        } else {
            sort_unchecked(v, ml, last, ideal, less);
            last = mf;
        }
    }
}

fn insertion_sort<T: Copy>(v: &mut [T], first: usize, last: usize, less: &impl Fn(&T, &T) -> bool) {
    if first == last {
        return;
    }
    let mut mid = first + 1;
    while mid != last {
        let val = v[mid];
        if less(&val, &v[first]) {
            // move [first, mid) up by one
            v.copy_within(first..mid, first + 1);
            v[first] = val;
        } else {
            let mut hole = mid;
            while less(&val, &v[hole - 1]) {
                v[hole] = v[hole - 1];
                hole -= 1;
            }
            v[hole] = val;
        }
        mid += 1;
    }
}

fn med3<T: Copy>(
    v: &mut [T],
    first: usize,
    mid: usize,
    last: usize,
    less: &impl Fn(&T, &T) -> bool,
) {
    if less(&v[mid], &v[first]) {
        v.swap(mid, first);
    }
    if less(&v[last], &v[mid]) {
        v.swap(last, mid);
        if less(&v[mid], &v[first]) {
            v.swap(mid, first);
        }
    }
}

fn guess_median<T: Copy>(
    v: &mut [T],
    first: usize,
    mid: usize,
    last: usize,
    less: &impl Fn(&T, &T) -> bool,
) {
    let count = last - first;
    if 40 < count {
        let step = (count + 1) >> 3;
        let two_step = step << 1;
        med3(v, first, first + step, first + two_step, less);
        med3(v, mid - step, mid, mid + step, less);
        med3(v, last - two_step, last - step, last, less);
        med3(v, first + step, mid, last - step, less);
    } else {
        med3(v, first, mid, last, less);
    }
}

fn partition_by_median_guess<T: Copy>(
    v: &mut [T],
    first: usize,
    last: usize,
    less: &impl Fn(&T, &T) -> bool,
) -> (usize, usize) {
    let mid = first + ((last - first) >> 1);
    guess_median(v, first, mid, last - 1, less);
    partition_by_pivot(v, first, mid, last, less)
}

fn partition_by_pivot<T: Copy>(
    v: &mut [T],
    first: usize,
    mut pfirst: usize,
    last: usize,
    less: &impl Fn(&T, &T) -> bool,
) -> (usize, usize) {
    let mut plast = pfirst + 1;
    while first < pfirst && !less(&v[pfirst - 1], &v[pfirst]) && !less(&v[pfirst], &v[pfirst - 1]) {
        pfirst -= 1;
    }
    while plast < last && !less(&v[plast], &v[pfirst]) && !less(&v[pfirst], &v[plast]) {
        plast += 1;
    }
    let mut gfirst = plast;
    let mut glast = pfirst;
    loop {
        while gfirst < last {
            if less(&v[pfirst], &v[gfirst]) {
            } else if less(&v[gfirst], &v[pfirst]) {
                break;
            } else if plast != gfirst {
                v.swap(plast, gfirst);
                plast += 1;
            } else {
                plast += 1;
            }
            gfirst += 1;
        }
        while first < glast {
            let gp = glast - 1;
            if less(&v[gp], &v[pfirst]) {
            } else if less(&v[pfirst], &v[gp]) {
                break;
            } else {
                pfirst -= 1;
                if pfirst != gp {
                    v.swap(pfirst, gp);
                }
            }
            glast -= 1;
        }
        if glast == first && gfirst == last {
            return (pfirst, plast);
        }
        if glast == first {
            if plast != gfirst {
                v.swap(pfirst, plast);
            }
            plast += 1;
            v.swap(pfirst, gfirst);
            pfirst += 1;
            gfirst += 1;
        } else if gfirst == last {
            glast -= 1;
            pfirst -= 1;
            if glast != pfirst {
                v.swap(glast, pfirst);
            }
            plast -= 1;
            v.swap(pfirst, plast);
        } else {
            glast -= 1;
            v.swap(gfirst, glast);
            gfirst += 1;
        }
    }
}

fn push_heap_by_index<T: Copy>(
    v: &mut [T],
    base: usize,
    mut hole: usize,
    top: usize,
    val: T,
    less: &impl Fn(&T, &T) -> bool,
) {
    while top < hole {
        let idx = (hole - 1) >> 1;
        if !less(&v[base + idx], &val) {
            break;
        }
        v[base + hole] = v[base + idx];
        hole = idx;
    }
    v[base + hole] = val;
}

fn pop_heap_hole_by_index<T: Copy>(
    v: &mut [T],
    base: usize,
    mut hole: usize,
    bottom: usize,
    val: T,
    less: &impl Fn(&T, &T) -> bool,
) {
    let top = hole;
    let mut idx = hole;
    let max_non_leaf = (bottom.wrapping_sub(1)) >> 1;
    while idx < max_non_leaf {
        idx = 2 * idx + 2;
        if less(&v[base + idx], &v[base + idx - 1]) {
            idx -= 1;
        }
        v[base + hole] = v[base + idx];
        hole = idx;
    }
    if idx == max_non_leaf && bottom % 2 == 0 {
        v[base + hole] = v[base + bottom - 1];
        hole = bottom - 1;
    }
    push_heap_by_index(v, base, hole, top, val, less);
}

fn make_heap<T: Copy>(v: &mut [T], first: usize, last: usize, less: &impl Fn(&T, &T) -> bool) {
    let bottom = last - first;
    let mut hole = bottom >> 1;
    while hole > 0 {
        hole -= 1;
        let val = v[first + hole];
        pop_heap_hole_by_index(v, first, hole, bottom, val, less);
    }
}

fn sort_heap<T: Copy>(v: &mut [T], first: usize, mut last: usize, less: &impl Fn(&T, &T) -> bool) {
    while last - first >= 2 {
        // _Pop_heap_unchecked: move the top to the end, re-heap the rest with the old last element
        last -= 1;
        let val = v[last];
        v[last] = v[first];
        pop_heap_hole_by_index(v, first, 0, last - first, val, less);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_by_key_like_std() {
        let mut v: Vec<(u32, u32)> = (0..500u32).map(|i| ((i * 7919) % 37, i)).collect();
        sort(&mut v, &|a: &(u32, u32), b: &(u32, u32)| a.0 < b.0);
        assert!(v.windows(2).all(|w| w[0].0 <= w[1].0));
        let mut heap: Vec<(u32, u32)> = (0..100u32).map(|i| ((i * 31) % 17, i)).collect();
        let n = heap.len();
        make_heap(&mut heap, 0, n, &|a: &(u32, u32), b: &(u32, u32)| a.0 < b.0);
        sort_heap(&mut heap, 0, n, &|a: &(u32, u32), b: &(u32, u32)| a.0 < b.0);
        assert!(heap.windows(2).all(|w| w[0].0 <= w[1].0));
    }
}
