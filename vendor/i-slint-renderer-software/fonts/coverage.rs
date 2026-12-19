// Relay: downsample large glyph masks once, before Slint caches them.
// Coordinates refer to the pen, not to the top-left of the glyph bitmap.
use alloc::vec::Vec;
use swash::scale::image::{Content, Image};

// Keep most weight inside the pixel. A small contribution from the adjacent
// half pixels softens stair steps without spreading stems over multiple pixels.
const FILTER: [u32; 4] = [1, 7, 7, 1];
const NORMALIZATION: u32 = 16 * 16;

/// Reduce a 2x coverage mask with a separable filter. Only final masks are cached.
pub(super) fn reduce(image: &mut Image) {
    let p = &mut image.placement;
    if image.content != Content::Mask || p.width == 0 || p.height == 0 {
        return;
    }
    let (w, h) = (p.width as i32, p.height as i32);
    let (left, top) = (p.left, -p.top);
    // Round outwards and leave room for the filter, even for negative bearings.
    let x0 = (left - 1).div_euclid(2);
    let y0 = (top - 1).div_euclid(2);
    let x1 = (left + w).div_euclid(2) + 1;
    let y1 = (top + h).div_euclid(2) + 1;
    let mut mask = Vec::with_capacity(((x1 - x0) * (y1 - y0)) as usize);
    for y in y0..y1 {
        for x in x0..x1 {
            let mut sum = 0u32;
            for (j, wy) in FILTER.into_iter().enumerate() {
                let sy = 2 * y - top + j as i32 - 1;
                if !(0..h).contains(&sy) {
                    continue;
                }
                let row = (sy * w) as usize;
                for (i, wx) in FILTER.into_iter().enumerate() {
                    let sx = 2 * x - left + i as i32 - 1;
                    if (0..w).contains(&sx) {
                        sum += wy * wx * image.data[row + sx as usize] as u32;
                    }
                }
            }
            mask.push(((sum + NORMALIZATION / 2) / NORMALIZATION) as u8);
        }
    }
    p.left = x0;
    p.top = -y0;
    p.width = (x1 - x0) as u32;
    p.height = (y1 - y0) as u32;
    image.data = mask;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(left: i32, top: i32, width: u32, height: u32) -> Image {
        let mut image = Image::new();
        image.placement = swash::zeno::Placement { left, top, width, height };
        image.data = alloc::vec![255; (width * height) as usize];
        image
    }

    #[test]
    fn keeps_coverage_for_odd_bearings_and_sizes() {
        for left in -3..=3 {
            for top in -3..=3 {
                let mut mask = block(left, top, 9, 7);
                reduce(&mut mask);
                let p = mask.placement;
                assert_eq!(mask.data.len(), (p.width * p.height) as usize);
                assert_eq!(p.left, (left - 1).div_euclid(2));
                assert_eq!(-p.top, (-top - 1).div_euclid(2));
                let ink: i32 = mask.data.iter().map(|v| *v as i32).sum();
                assert!((4 * ink - 9 * 7 * 255).abs() <= 2 * mask.data.len() as i32);
                assert!(mask.data.contains(&255));
                assert!(mask.data.iter().any(|v| *v > 0 && *v < 255));
            }
        }
    }

    #[test]
    fn aligned_stem_has_symmetric_edges_and_preserves_baseline() {
        let mut mask = block(-2, 2, 4, 4);
        reduce(&mut mask);
        let p = mask.placement;
        assert_eq!((p.left, p.top, p.width, p.height), (-2, 2, 4, 4));
        assert_eq!(
            mask.data,
            [1, 15, 15, 1, 15, 224, 224, 15, 15, 224, 224, 15, 1, 15, 15, 1]
        );
    }

    #[test]
    fn skips_empty_and_color_images() {
        let mut empty = Image::new();
        reduce(&mut empty);
        assert!(empty.data.is_empty());
        let mut emoji = block(0, 2, 2, 2);
        emoji.content = Content::Color;
        emoji.data = alloc::vec![128; 16];
        reduce(&mut emoji);
        assert_eq!(emoji.data, [128; 16]);
        assert_eq!(emoji.placement.width, 2);
    }
}
