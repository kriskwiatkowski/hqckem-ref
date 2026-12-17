use crate::common::consts::*;
use crate::field::*;

// ============================================================================
// Reed-Solomon Code RS(n1, k, 2*t)
// ============================================================================
// Systematic Reed-Solomon code over GF(256) used as the outer code.
// Can correct up to t symbol errors.

/// Compute syndromes for RS decoding.
/// Syndrome s_i = sum_j cdw[j] * alpha^{(i+1)*j} for i=0..2*t-1.
fn compute_syndromes(out: &mut [u16], cdw: &[u8], n1: usize, t: usize) {
    for i in 0..(2 * t) {
        let mut si = cdw[0] as u16;
        for j in 1..n1 {
            let exp = ((i + 1) * j) % 255;
            si ^= gf_mul(cdw[j] as u16, GF_EXP[exp]);
        }
        out[i] = si;
    }
}

/// Constant-time nonzero mask: 0xFFFF if x != 0, else 0x0000.
#[inline(always)]
fn make_nonzero_mask(x: u16) -> u16 {
    0u16.wrapping_sub((x | x.wrapping_neg()) >> 15)
}

/// Constant-time zero test for an 8-bit value: returns 1 if x == 0, else 0.
#[inline(always)]
fn is_zero(x: u8) -> u8 {
    let t = (x as u16) | (x as u16).wrapping_neg();
    (((t >> 8) ^ 1) & 1) as u8
}

/// Powers of a message-position evaluation point.
/// `out[j-1] = beta^j` for j = 1..=t, where beta = alpha^{e_beta}.
#[inline(always)]
fn beta_inv_powers(out: &mut [u16], e_beta: usize, t: usize) {
    for j in 1..=t {
        out[j - 1] = GF_EXP[(e_beta * j) % 255];
    }
}

/// Exponent of the evaluation point used for message symbol `i`.
/// Message symbol `i` sits at codeword position `i + n1 - k`, so the Chien
/// search evaluates sigma at alpha^{-(i + n1 - k)}.
#[inline(always)]
fn eval_exponent(i: usize, n1: usize, k: usize) -> usize {
    (255 - (i + n1 - k)) % 255
}

/// Evaluate a t-capped polynomial at a point using precomputed powers.
/// out = poly[0] ^ sum_{j=1..t} poly[j] * beta^j
fn evaluate_poly_at_powers(poly: &[u16], beta_pows: &[u16], t: usize) -> u16 {
    let mut out = poly[0];
    for j in 1..=t {
        out ^= gf_mul(poly[j], beta_pows[j - 1]);
    }
    out
}

/// Berlekamp-Massey algorithm: compute the error-locator polynomial sigma(X).
/// Uses constant-time operations to avoid timing leaks.
fn compute_error_locator_polynomial(sigma: &mut [u16], syndrome: &[u16], t: usize) {
    let mut deg_sigma: u16 = 0;
    let mut sigma_mu: [u16; MAX_T + 1] = [0u16; MAX_T + 1];
    let mut x_sigma_rho: [u16; MAX_T + 1] = [0u16; MAX_T + 1];
    let mut deg_sigma_rho: u16 = 0;
    let mut rho: u16 = u16::MAX; // represents -1
    let mut d_rho: u16 = 1;
    let mut d_mu: u16 = syndrome[0];

    sigma[0] = 1;
    x_sigma_rho[1] = 1;

    for mu in 0..(2 * t) {
        // 0xFFFF if d_mu != 0
        let d_nonzero_mask = make_nonzero_mask(d_mu);

        sigma_mu[..=t].copy_from_slice(&sigma[..=t]);
        let deg_sigma_mu = deg_sigma;

        let d_mu_over_d_rho = gf_mul(d_mu, gf_inverse(d_rho));
        let upper = core::cmp::min(mu + 1, t);
        for i in 1..=upper {
            sigma[i] ^= gf_mul(d_mu_over_d_rho, x_sigma_rho[i]);
        }

        let deg_x_sigma_rho = (mu as u16).wrapping_sub(rho).wrapping_add(deg_sigma_rho);
        // 0xFFFF if deg_sigma_mu < deg_x_sigma_rho
        let deg_would_grow_mask = 0u16.wrapping_sub(deg_sigma_mu.wrapping_sub(deg_x_sigma_rho) >> 15);
        let promote_mask = d_nonzero_mask & deg_would_grow_mask;

        deg_sigma ^= promote_mask & (deg_x_sigma_rho ^ deg_sigma);

        for i in (1..=t).rev() {
            x_sigma_rho[i] = (promote_mask & sigma_mu[i - 1]) ^ (!promote_mask & x_sigma_rho[i - 1]);
        }
        deg_sigma_rho ^= promote_mask & (deg_sigma_mu ^ deg_sigma_rho);
        rho ^= promote_mask & ((mu as u16) ^ rho);
        d_rho ^= promote_mask & (d_mu ^ d_rho);

        if mu + 1 < 2 * t {
            d_mu = syndrome[mu + 1];
            for i in 1..=upper {
                d_mu ^= gf_mul(sigma[i], syndrome[mu + 1 - i]);
            }
        }
    }
}

/// Chien search restricted to the message positions.
/// Sets error_positions[i]=1 when the evaluation point of message symbol i is a
/// root of sigma(X), i.e. that symbol is in error.
fn compute_error_positions(
    error_positions: &mut [u8],
    sigma: &[u16],
    n1: usize,
    k: usize,
    t: usize,
) {
    let mut beta_pows: [u16; MAX_T] = [0u16; MAX_T];
    for i in 0..k {
        beta_inv_powers(&mut beta_pows, eval_exponent(i, n1, k), t);
        let val = evaluate_poly_at_powers(sigma, &beta_pows, t);
        error_positions[i] = is_zero((val & 0xFF) as u8);
    }
}

/// Constant-time batch inversion in GF(256).
/// Inverts all k elements with a single field inversion. Zero inputs are
/// mapped to 1 so that 0 is never inverted.
fn batch_inverse(inv: &mut [u8], a: &[u8], k: usize) {
    let mut prefix: [u8; MAX_K] = [0u8; MAX_K];
    let mut acc: u8 = 1;

    for i in 0..k {
        let safe_a = a[i] | is_zero(a[i]);
        prefix[i] = acc;
        acc = gf_mul(acc as u16, safe_a as u16) as u8;
    }

    let inv_all = gf_inverse(acc as u16) as u8;
    let mut suffix: u8 = 1;
    for i in (0..k).rev() {
        let safe_a = a[i] | is_zero(a[i]);
        let prod_except_i = gf_mul(prefix[i] as u16, suffix as u16) as u8;
        inv[i] = gf_mul(prod_except_i as u16, inv_all as u16) as u8;
        suffix = gf_mul(suffix as u16, safe_a as u16) as u8;
    }
}

/// Compute error values on the message positions (Forney) and write out the
/// corrected message.
///
/// 1) Build the auxiliary polynomial z(X) from the syndromes and sigma.
/// 2) Form the odd part of sigma (its formal derivative in GF(256)).
/// 3) Evaluate z and sigma_odd at every message point.
/// 4) message[i] = cdw[i + n1 - k] ^ z(beta)/sigma_odd(beta) at flagged positions.
fn correct_errors(
    message: &mut [u8],
    cdw: &[u8],
    syndromes: &[u16],
    sigma: &[u16],
    error_positions: &[u8],
    n1: usize,
    k: usize,
    t: usize,
) {
    let mut z: [u16; MAX_T + 1] = [0u16; MAX_T + 1];
    z[0] = 1;
    for i in 0..t {
        z[i + 1] = syndromes[i];
        for j in 0..i {
            z[i + 1] ^= gf_mul(sigma[j + 1], syndromes[i - 1 - j]);
        }
        z[i + 1] ^= sigma[i + 1];
    }

    let mut sigma_odd: [u16; MAX_T + 1] = [0u16; MAX_T + 1];
    let mut i = 1;
    while i <= t {
        sigma_odd[i] = sigma[i];
        i += 2;
    }

    let mut numerator: [u8; MAX_K] = [0u8; MAX_K];
    let mut denominator: [u8; MAX_K] = [0u8; MAX_K];
    let mut beta_pows: [u16; MAX_T] = [0u16; MAX_T];
    for i in 0..k {
        beta_inv_powers(&mut beta_pows, eval_exponent(i, n1, k), t);
        numerator[i] = evaluate_poly_at_powers(&z, &beta_pows, t) as u8;
        denominator[i] = evaluate_poly_at_powers(&sigma_odd, &beta_pows, t) as u8;
    }

    let mut inverse_denominator: [u8; MAX_K] = [0u8; MAX_K];
    batch_inverse(&mut inverse_denominator, &denominator, k);

    for i in 0..k {
        let has_error = make_nonzero_mask(error_positions[i] as u16);
        let den_nonzero = make_nonzero_mask(denominator[i] as u16);
        let valid = has_error & den_nonzero;

        let mag = gf_mul(numerator[i] as u16, inverse_denominator[i] as u16);
        let corr = (valid & mag) as u8;
        message[i] = cdw[i + (n1 - k)] ^ corr;
    }
}

/// RS decoding: decode an n1-symbol codeword to extract the k-byte message.
/// Uses syndrome computation, Berlekamp-Massey, Chien search over the message
/// positions, and the Forney algorithm.
pub(crate) fn rs_decode(cdw_k: &mut [u8], cdw_in: &[u8], n1: usize, k: usize, t: usize) {
    let mut syndromes: [u16; 2 * MAX_T] = [0u16; 2 * MAX_T];
    let mut sigma: [u16; MAX_T + 1] = [0u16; MAX_T + 1];
    let mut error_positions: [u8; MAX_K] = [0u8; MAX_K];

    compute_syndromes(&mut syndromes, cdw_in, n1, t);
    compute_error_locator_polynomial(&mut sigma, &syndromes, t);
    compute_error_positions(&mut error_positions, &sigma, n1, k, t);
    correct_errors(
        cdw_k,
        cdw_in,
        &syndromes,
        &sigma,
        &error_positions,
        n1,
        k,
        t,
    );
}

/// Encode a k-byte message into an n1-symbol RS codeword in systematic form.
/// Output format: [parity symbols (n1-k)] || [message symbols (k)].
pub(crate) fn rs_encode(cdw: &mut [u8], msg: &[u8], n1: usize, k: usize, g_poly: &[u8]) {
    let nm_k: usize = n1 - k; // = 2*delta = PARAM_G - 1
    for i in 0..k {
        let gate = (msg[k - 1 - i] ^ cdw[nm_k - 1]) as u16;
        let mut tmp = [0u8; MAX_N1];
        for (j, &c) in g_poly.iter().enumerate() {
            tmp[j] = gf_mul(gate, c as u16) as u8;
        }
        for kk in (1..nm_k).rev() {
            cdw[kk] = cdw[kk - 1] ^ tmp[kk];
        }
        cdw[0] = tmp[0];
    }
    cdw[nm_k..n1].copy_from_slice(msg);
}

