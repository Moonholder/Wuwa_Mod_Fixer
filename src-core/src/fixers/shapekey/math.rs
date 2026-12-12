// src-core/src/fixers/shapekey/math.rs
// IEEE 754 half-precision conversion and shape key buffer math helpers.

/// Converts an f32 into an IEEE 754 half float (round to nearest even).
pub(crate) fn f32_to_f16(v: f32) -> u16 {
    let bits = v.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32 - 127 + 15;
    let mant = bits & 0x007f_ffff;

    if exp >= 0x1f {
        return sign | 0x7c00; // inf / nan
    }
    if exp <= 0 {
        if exp < -10 {
            return sign; // underflow to zero
        }
        let m = ((mant | 0x0080_0000) >> (1 - exp)) as u32;
        let m = (m + 0x1000) >> 13;
        return sign | (m as u16 & 0x03ff);
    }
    let half = sign | ((exp as u16) << 10) | ((mant >> 13) as u16);
    let rem = mant & 0x1fff;
    if rem > 0x1000 || (rem == 0x1000 && (half & 1) == 1) {
        half.wrapping_add(1)
    } else {
        half
    }
}

/// Converts an IEEE 754 half-precision float (16-bit) to f32.
pub(crate) fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h & 0x8000) as u32) << 16;
    let exp = (h & 0x7c00) >> 10;
    let mant = (h & 0x03ff) as u32;

    if exp == 0 {
        if mant == 0 {
            f32::from_bits(sign)
        } else {
            let mut m = mant << 13;
            let mut e = 127 - 14;
            while (m & 0x00800000) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= !0x00800000;
            f32::from_bits(sign | ((e as u32) << 23) | m)
        }
    } else if exp == 31 {
        f32::from_bits(sign | 0x7f800000 | (mant << 13))
    } else {
        let e = (exp as i32 - 15 + 127) as u32;
        let m = mant << 13;
        f32::from_bits(sign | (e << 23) | m)
    }
}

/// Scales every f16 component of a stride wide payload in place.
pub(super) fn scale_payload(payload: &mut [u8], stride: usize, factor: f32) {
    if (factor - 1.0).abs() < 1e-6 {
        return;
    }
    for chunk in payload.chunks_exact_mut(stride) {
        for c in 0..stride / 2 {
            let u = u16::from_le_bytes([chunk[c * 2], chunk[c * 2 + 1]]);
            let scaled = f16_to_f32(u) * factor;
            chunk[c * 2..c * 2 + 2].copy_from_slice(&f32_to_f16(scaled).to_le_bytes());
        }
    }
}

/// Computes mean X-axis displacement across shape key vertices.
pub(super) fn calculate_mean_x(vals: &[u8], count: usize, stride: usize) -> f32 {
    if count == 0 || stride < 2 {
        return 0.0;
    }
    let mut sum = 0.0f32;
    let mut valid_verts = 0usize;
    for i in 0..count {
        let offset = i * stride;
        if offset + 2 <= vals.len() {
            let u = u16::from_le_bytes([vals[offset], vals[offset + 1]]);
            sum += f16_to_f32(u);
            valid_verts += 1;
        }
    }
    if valid_verts > 0 { sum / valid_verts as f32 } else { 0.0 }
}
