use crate::coders::*;
use crate::common::consts::*;

// ============================================================================
// Reed-Solomon Generator Polynomials
// ============================================================================
// Generator polynomials g(x) for RS codes used in the concatenated encoding scheme
// Each polynomial has degree 2*t (where t is the error correction capability)

/// Generator polynomial for HQC-128: degree 30, RS(46,16)
pub(crate) const G_POLY_128: &[u8] = &[
    74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87, 113, 104,
    184, 197, 111, 89, 81, 156, 71, 128, 217, 1,
];

/// Generator polynomial for HQC-192: degree 32, RS(56,24)
pub(crate) const G_POLY_192: &[u8] = &[
    56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112, 11, 231, 1, 144,
    201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1,
];

/// Generator polynomial for HQC-256: degree 58, RS(90,32)
pub(crate) const G_POLY_256: &[u8] = &[
    35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82, 164,
    117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5, 142, 213,
    238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1,
];

// ============================================================================
// Concatenated Code (Reed-Solomon + Reed-Muller)
// ============================================================================
// HQC uses a concatenated code: outer RS code followed by inner RM code.
// This provides both good distance properties and efficient decoding.

/// Encode k-byte message to n1*n2-bit codeword using concatenated code.
/// First applies RS(n1, k) encoding, then RM(1,7) encoding.
pub(crate) fn code_encode(
    out: &mut [u64],
    m: &[u8],
    n1: usize,
    n2: usize,
    k: usize,
    n1n2_size_64: usize,
    g_poly: &[u8]) {
    let mut cdw: [u8; MAX_N1] = [0u8; MAX_N1];
    rs_encode(&mut cdw, m, n1, k, g_poly);
    rm_encode(out, &cdw, n1, n2, n1n2_size_64);
}

/// Decode n1*n2-bit codeword to k-byte message using concatenated code.
/// First applies RM decoding, then RS decoding.
pub(crate) fn code_decode(out: &mut [u8], em: &[u64], n1: usize, n2: usize, k: usize, t: usize) {
    let mut rs_cdw: [u8; MAX_N1] = [0u8; MAX_N1];
    rm_decode(&mut rs_cdw, em, n1, n2);
    rs_decode(out, &rs_cdw, n1, k, t);
}
