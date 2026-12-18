use std::borrow::Cow;

/// Normalize a UTF-8 string to Unicode Normalization Form C (NFC).
///
/// Fast-paths ASCII strings with zero allocation.
pub fn normalize_nfc(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        return Cow::Borrowed(s);
    }
    #[cfg(target_os = "macos")]
    {
        macos::normalize_nfc(s)
    }
    #[cfg(not(target_os = "macos"))]
    {
        portable::normalize_nfc(s)
    }
}

/// Normalize to NFC and case-fold for case-insensitive path comparison.
///
/// Fast-paths ASCII strings.
pub fn fold_case_nfc(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    let nfc = normalize_nfc(s);
    let lower = nfc.to_lowercase();
    normalize_nfc(&lower).into_owned()
}

#[cfg(target_os = "macos")]
mod macos {
    use std::borrow::Cow;
    use std::ffi::c_void;

    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFMutableStringRef = *mut c_void;
    type CFIndex = isize;
    type CFStringEncoding = u32;
    type CFStringNormalizationForm = CFIndex;

    const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
    const K_CF_STRING_NORMALIZATION_FORM_C: CFStringNormalizationForm = 2;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: CFStringEncoding,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFStringCreateMutableCopy(
            alloc: CFAllocatorRef,
            max_length: CFIndex,
            the_string: CFStringRef,
        ) -> CFMutableStringRef;
        fn CFStringNormalize(
            the_string: CFMutableStringRef,
            the_form: CFStringNormalizationForm,
        );
        fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
        fn CFStringGetMaximumSizeForEncoding(
            length: CFIndex,
            encoding: CFStringEncoding,
        ) -> CFIndex;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut u8,
            buffer_size: CFIndex,
            encoding: CFStringEncoding,
        ) -> u8;
        fn CFRelease(cf: *const c_void);
    }

    pub(super) fn normalize_nfc(s: &str) -> Cow<'_, str> {
        if s.is_empty() {
            return Cow::Borrowed(s);
        }
        unsafe {
            let cf_str = CFStringCreateWithBytes(
                std::ptr::null(),
                s.as_ptr(),
                s.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
                0,
            );
            if cf_str.is_null() {
                return Cow::Borrowed(s);
            }
            let mutable = CFStringCreateMutableCopy(std::ptr::null(), 0, cf_str);
            CFRelease(cf_str);
            if mutable.is_null() {
                return Cow::Borrowed(s);
            }
            CFStringNormalize(mutable, K_CF_STRING_NORMALIZATION_FORM_C);
            let utf16_len = CFStringGetLength(mutable);
            let max_bytes =
                CFStringGetMaximumSizeForEncoding(utf16_len, K_CF_STRING_ENCODING_UTF8) + 1;
            let mut buf = vec![0u8; max_bytes.max(1) as usize];
            let ok = CFStringGetCString(
                mutable,
                buf.as_mut_ptr(),
                buf.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
            );
            CFRelease(mutable as *const c_void);
            if ok == 0 {
                return Cow::Borrowed(s);
            }
            let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            buf.truncate(nul);
            match String::from_utf8(buf) {
                Ok(out) if out == s => Cow::Borrowed(s),
                Ok(out) => Cow::Owned(out),
                Err(_) => Cow::Borrowed(s),
            }
        }
    }
}

#[cfg(any(not(target_os = "macos"), test))]
pub(crate) mod portable {
    use std::borrow::Cow;

    // Hangul algorithmic composition constants (Unicode Standard §3.12).
    const S_BASE: u32 = 0xAC00;
    const L_BASE: u32 = 0x1100;
    const V_BASE: u32 = 0x1161;
    const T_BASE: u32 = 0x11A7;
    const L_COUNT: u32 = 19;
    const V_COUNT: u32 = 21;
    const T_COUNT: u32 = 28;
    const N_COUNT: u32 = V_COUNT * T_COUNT; // 588
    const S_COUNT: u32 = L_COUNT * N_COUNT; // 11172

    fn ccc(ch: char) -> u8 {
        match ch as u32 {
            0x0300..=0x0314 | 0x033D..=0x0344 | 0x0346 | 0x034A..=0x034C | 0x0350..=0x0352
            | 0x0357 | 0x035B | 0x0363..=0x036F => 230, // Above
            0x0316..=0x0319 | 0x031C..=0x0320 | 0x0323..=0x0326 | 0x0329..=0x0333
            | 0x0339..=0x033C | 0x0347..=0x0349 | 0x034D..=0x034E | 0x0353..=0x0356
            | 0x0359..=0x035A => 220, // Below
            0x0327 | 0x0328 => 202, // Attached Below
            0x031B => 216, // Attached Above Right (horn)
            0x0321 | 0x0322 => 202,
            0x0334..=0x0338 => 1, // Overlay
            0x0345 => 240, // Iota subscript
            _ => 0,
        }
    }

    fn compose_pair(a: char, b: char) -> Option<char> {
        let a_u = a as u32;
        let b_u = b as u32;

        // Hangul L + V -> LV
        if (L_BASE..L_BASE + L_COUNT).contains(&a_u) && (V_BASE..V_BASE + V_COUNT).contains(&b_u) {
            let l_idx = a_u - L_BASE;
            let v_idx = b_u - V_BASE;
            return char::from_u32(S_BASE + (l_idx * V_COUNT + v_idx) * T_COUNT);
        }
        // Hangul LV + T -> LVT
        if (S_BASE..S_BASE + S_COUNT).contains(&a_u)
            && (a_u - S_BASE) % T_COUNT == 0
            && (T_BASE + 1..T_BASE + T_COUNT).contains(&b_u)
        {
            return char::from_u32(a_u + (b_u - T_BASE));
        }

        // Common Latin, Extended Latin, Greek, and Cyrillic canonical compositions.
        match (a, b) {
            // Grave (U+0300)
            ('A', '\u{0300}') => Some('\u{00C0}'),
            ('E', '\u{0300}') => Some('\u{00C8}'),
            ('I', '\u{0300}') => Some('\u{00CC}'),
            ('O', '\u{0300}') => Some('\u{00D2}'),
            ('U', '\u{0300}') => Some('\u{00D9}'),
            ('a', '\u{0300}') => Some('\u{00E0}'),
            ('e', '\u{0300}') => Some('\u{00E8}'),
            ('i', '\u{0300}') => Some('\u{00EC}'),
            ('o', '\u{0300}') => Some('\u{00F2}'),
            ('u', '\u{0300}') => Some('\u{00F9}'),
            ('N', '\u{0300}') => Some('\u{01F8}'),
            ('n', '\u{0300}') => Some('\u{01F9}'),
            ('W', '\u{0300}') => Some('\u{1E80}'),
            ('w', '\u{0300}') => Some('\u{1E81}'),
            ('Y', '\u{0300}') => Some('\u{1EF2}'),
            ('y', '\u{0300}') => Some('\u{1EF3}'),
            // Acute (U+0301)
            ('A', '\u{0301}') => Some('\u{00C1}'),
            ('E', '\u{0301}') => Some('\u{00C9}'),
            ('I', '\u{0301}') => Some('\u{00CD}'),
            ('O', '\u{0301}') => Some('\u{00D3}'),
            ('U', '\u{0301}') => Some('\u{00DA}'),
            ('Y', '\u{0301}') => Some('\u{00DD}'),
            ('a', '\u{0301}') => Some('\u{00E1}'),
            ('e', '\u{0301}') => Some('\u{00E9}'),
            ('i', '\u{0301}') => Some('\u{00ED}'),
            ('o', '\u{0301}') => Some('\u{00F3}'),
            ('u', '\u{0301}') => Some('\u{00FA}'),
            ('y', '\u{0301}') => Some('\u{00FD}'),
            ('C', '\u{0301}') => Some('\u{0106}'),
            ('c', '\u{0301}') => Some('\u{0107}'),
            ('L', '\u{0301}') => Some('\u{0139}'),
            ('l', '\u{0301}') => Some('\u{013A}'),
            ('N', '\u{0301}') => Some('\u{0143}'),
            ('n', '\u{0301}') => Some('\u{0144}'),
            ('R', '\u{0301}') => Some('\u{0154}'),
            ('r', '\u{0301}') => Some('\u{0155}'),
            ('S', '\u{0301}') => Some('\u{015A}'),
            ('s', '\u{0301}') => Some('\u{015B}'),
            ('Z', '\u{0301}') => Some('\u{0179}'),
            ('z', '\u{0301}') => Some('\u{017A}'),
            // Circumflex (U+0302)
            ('A', '\u{0302}') => Some('\u{00C2}'),
            ('E', '\u{0302}') => Some('\u{00CA}'),
            ('I', '\u{0302}') => Some('\u{00CE}'),
            ('O', '\u{0302}') => Some('\u{00D4}'),
            ('U', '\u{0302}') => Some('\u{00DB}'),
            ('a', '\u{0302}') => Some('\u{00E2}'),
            ('e', '\u{0302}') => Some('\u{00EA}'),
            ('i', '\u{0302}') => Some('\u{00EE}'),
            ('o', '\u{0302}') => Some('\u{00F4}'),
            ('u', '\u{0302}') => Some('\u{00FB}'),
            ('C', '\u{0302}') => Some('\u{0108}'),
            ('c', '\u{0302}') => Some('\u{0109}'),
            ('G', '\u{0302}') => Some('\u{011C}'),
            ('g', '\u{0302}') => Some('\u{011D}'),
            ('H', '\u{0302}') => Some('\u{0124}'),
            ('h', '\u{0302}') => Some('\u{0125}'),
            ('J', '\u{0302}') => Some('\u{0134}'),
            ('j', '\u{0302}') => Some('\u{0135}'),
            ('S', '\u{0302}') => Some('\u{015C}'),
            ('s', '\u{0302}') => Some('\u{015D}'),
            ('W', '\u{0302}') => Some('\u{0174}'),
            ('w', '\u{0302}') => Some('\u{0175}'),
            ('Y', '\u{0302}') => Some('\u{0176}'),
            ('y', '\u{0302}') => Some('\u{0177}'),
            // Tilde (U+0303)
            ('A', '\u{0303}') => Some('\u{00C3}'),
            ('N', '\u{0303}') => Some('\u{00D1}'),
            ('O', '\u{0303}') => Some('\u{00D5}'),
            ('a', '\u{0303}') => Some('\u{00E3}'),
            ('n', '\u{0303}') => Some('\u{00F1}'),
            ('o', '\u{0303}') => Some('\u{00F5}'),
            ('I', '\u{0303}') => Some('\u{0128}'),
            ('i', '\u{0303}') => Some('\u{0129}'),
            ('U', '\u{0303}') => Some('\u{0168}'),
            ('u', '\u{0303}') => Some('\u{0169}'),
            // Macron (U+0304)
            ('A', '\u{0304}') => Some('\u{0100}'),
            ('a', '\u{0304}') => Some('\u{0101}'),
            ('E', '\u{0304}') => Some('\u{0112}'),
            ('e', '\u{0304}') => Some('\u{0113}'),
            ('I', '\u{0304}') => Some('\u{012A}'),
            ('i', '\u{0304}') => Some('\u{012B}'),
            ('O', '\u{0304}') => Some('\u{014C}'),
            ('o', '\u{0304}') => Some('\u{014D}'),
            ('U', '\u{0304}') => Some('\u{016A}'),
            ('u', '\u{0304}') => Some('\u{016B}'),
            // Breve (U+0306)
            ('A', '\u{0306}') => Some('\u{0102}'),
            ('a', '\u{0306}') => Some('\u{0103}'),
            ('E', '\u{0306}') => Some('\u{0114}'),
            ('e', '\u{0306}') => Some('\u{0115}'),
            ('G', '\u{0306}') => Some('\u{011E}'),
            ('g', '\u{0306}') => Some('\u{011F}'),
            ('I', '\u{0306}') => Some('\u{012C}'),
            ('i', '\u{0306}') => Some('\u{012D}'),
            ('O', '\u{0306}') => Some('\u{014E}'),
            ('o', '\u{0306}') => Some('\u{014F}'),
            ('U', '\u{0306}') => Some('\u{016C}'),
            ('u', '\u{0306}') => Some('\u{016D}'),
            ('\u{0418}', '\u{0306}') => Some('\u{0419}'), // Cyrillic Й
            ('\u{0438}', '\u{0306}') => Some('\u{0439}'), // Cyrillic й
            // Dot Above (U+0307)
            ('C', '\u{0307}') => Some('\u{010A}'),
            ('c', '\u{0307}') => Some('\u{010B}'),
            ('E', '\u{0307}') => Some('\u{0116}'),
            ('e', '\u{0307}') => Some('\u{0117}'),
            ('G', '\u{0307}') => Some('\u{0120}'),
            ('g', '\u{0307}') => Some('\u{0121}'),
            ('I', '\u{0307}') => Some('\u{0130}'),
            ('Z', '\u{0307}') => Some('\u{017B}'),
            ('z', '\u{0307}') => Some('\u{017C}'),
            // Diaeresis (U+0308)
            ('A', '\u{0308}') => Some('\u{00C4}'),
            ('E', '\u{0308}') => Some('\u{00CB}'),
            ('I', '\u{0308}') => Some('\u{00CF}'),
            ('O', '\u{0308}') => Some('\u{00D6}'),
            ('U', '\u{0308}') => Some('\u{00DC}'),
            ('Y', '\u{0308}') => Some('\u{0178}'),
            ('a', '\u{0308}') => Some('\u{00E4}'),
            ('e', '\u{0308}') => Some('\u{00EB}'),
            ('i', '\u{0308}') => Some('\u{00EF}'),
            ('o', '\u{0308}') => Some('\u{00F6}'),
            ('u', '\u{0308}') => Some('\u{00FC}'),
            ('y', '\u{0308}') => Some('\u{00FF}'),
            ('\u{0415}', '\u{0308}') => Some('\u{0401}'), // Cyrillic Ё
            ('\u{0435}', '\u{0308}') => Some('\u{0451}'), // Cyrillic ё
            // Ring Above (U+030A)
            ('A', '\u{030A}') => Some('\u{00C5}'),
            ('a', '\u{030A}') => Some('\u{00E5}'),
            ('U', '\u{030A}') => Some('\u{016E}'),
            ('u', '\u{030A}') => Some('\u{016F}'),
            // Double Acute (U+030B)
            ('O', '\u{030B}') => Some('\u{0150}'),
            ('o', '\u{030B}') => Some('\u{0151}'),
            ('U', '\u{030B}') => Some('\u{0170}'),
            ('u', '\u{030B}') => Some('\u{0171}'),
            // Caron (U+030C)
            ('C', '\u{030C}') => Some('\u{010C}'),
            ('c', '\u{030C}') => Some('\u{010D}'),
            ('D', '\u{030C}') => Some('\u{010E}'),
            ('d', '\u{030C}') => Some('\u{010F}'),
            ('E', '\u{030C}') => Some('\u{011A}'),
            ('e', '\u{030C}') => Some('\u{011B}'),
            ('L', '\u{030C}') => Some('\u{013D}'),
            ('l', '\u{030C}') => Some('\u{013E}'),
            ('N', '\u{030C}') => Some('\u{0147}'),
            ('n', '\u{030C}') => Some('\u{0148}'),
            ('R', '\u{030C}') => Some('\u{0158}'),
            ('r', '\u{030C}') => Some('\u{0159}'),
            ('S', '\u{030C}') => Some('\u{0160}'),
            ('s', '\u{030C}') => Some('\u{0161}'),
            ('T', '\u{030C}') => Some('\u{0164}'),
            ('t', '\u{030C}') => Some('\u{0165}'),
            ('Z', '\u{030C}') => Some('\u{017D}'),
            ('z', '\u{030C}') => Some('\u{017E}'),
            // Cedilla (U+0327)
            ('C', '\u{0327}') => Some('\u{00C7}'),
            ('c', '\u{0327}') => Some('\u{00E7}'),
            ('G', '\u{0327}') => Some('\u{0122}'),
            ('g', '\u{0327}') => Some('\u{0123}'),
            ('K', '\u{0327}') => Some('\u{0136}'),
            ('k', '\u{0327}') => Some('\u{0137}'),
            ('L', '\u{0327}') => Some('\u{013B}'),
            ('l', '\u{0327}') => Some('\u{013C}'),
            ('N', '\u{0327}') => Some('\u{0145}'),
            ('n', '\u{0327}') => Some('\u{0146}'),
            ('R', '\u{0327}') => Some('\u{0156}'),
            ('r', '\u{0327}') => Some('\u{0157}'),
            ('S', '\u{0327}') => Some('\u{015E}'),
            ('s', '\u{0327}') => Some('\u{015F}'),
            ('T', '\u{0327}') => Some('\u{0162}'),
            ('t', '\u{0327}') => Some('\u{0163}'),
            // Ogonek (U+0328)
            ('A', '\u{0328}') => Some('\u{0104}'),
            ('a', '\u{0328}') => Some('\u{0105}'),
            ('E', '\u{0328}') => Some('\u{0118}'),
            ('e', '\u{0328}') => Some('\u{0119}'),
            ('I', '\u{0328}') => Some('\u{012E}'),
            ('i', '\u{0328}') => Some('\u{012F}'),
            ('U', '\u{0328}') => Some('\u{0172}'),
            ('u', '\u{0328}') => Some('\u{0173}'),
            // Greek tonos / dialytika
            ('\u{0391}', '\u{0301}') => Some('\u{0386}'),
            ('\u{0395}', '\u{0301}') => Some('\u{0388}'),
            ('\u{0397}', '\u{0301}') => Some('\u{0389}'),
            ('\u{0399}', '\u{0301}') => Some('\u{038A}'),
            ('\u{039F}', '\u{0301}') => Some('\u{038C}'),
            ('\u{03A5}', '\u{0301}') => Some('\u{038E}'),
            ('\u{03A9}', '\u{0301}') => Some('\u{038F}'),
            ('\u{03B1}', '\u{0301}') => Some('\u{03AC}'),
            ('\u{03B5}', '\u{0301}') => Some('\u{03AD}'),
            ('\u{03B7}', '\u{0301}') => Some('\u{03AE}'),
            ('\u{03B9}', '\u{0301}') => Some('\u{03AF}'),
            ('\u{03BF}', '\u{0301}') => Some('\u{03CC}'),
            ('\u{03C5}', '\u{0301}') => Some('\u{03CD}'),
            ('\u{03C9}', '\u{0301}') => Some('\u{03CE}'),
            _ => None,
        }
    }

    pub(crate) fn normalize_nfc(s: &str) -> Cow<'_, str> {
        let mut chars: Vec<char> = s.chars().collect();
        // 1. Canonical ordering of combining marks between starters (ccc == 0).
        let mut i = 0;
        while i < chars.len() {
            if ccc(chars[i]) == 0 {
                i += 1;
                continue;
            }
            let start = i;
            while i < chars.len() && ccc(chars[i]) != 0 {
                i += 1;
            }
            chars[start..i].sort_by_key(|&c| ccc(c));
        }

        // 2. Canonical composition.
        let mut out: Vec<char> = Vec::with_capacity(chars.len());
        let mut starter_idx: Option<usize> = None;
        let mut last_ccc: u8 = 0;

        for ch in chars {
            let ch_ccc = ccc(ch);
            if let Some(s_idx) = starter_idx {
                let not_blocked = last_ccc == 0 || last_ccc < ch_ccc;
                if not_blocked {
                    if let Some(composed) = compose_pair(out[s_idx], ch) {
                        out[s_idx] = composed;
                        continue;
                    }
                }
            }
            if ch_ccc == 0 {
                starter_idx = Some(out.len());
                last_ccc = 0;
            } else {
                last_ccc = ch_ccc;
            }
            out.push(ch);
        }

        let normalized: String = out.into_iter().collect();
        if normalized == s {
            Cow::Borrowed(s)
        } else {
            Cow::Owned(normalized)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_fast_path_borrows() {
        let s = "README.md";
        assert!(matches!(normalize_nfc(s), Cow::Borrowed("README.md")));
        assert_eq!(fold_case_nfc(s), "readme.md");
    }

    #[test]
    fn nfd_to_nfc_and_case_folding() {
        let nfd = "cafe\u{0301}.txt";
        let nfc = "caf\u{00e9}.txt";
        assert_eq!(normalize_nfc(nfd).as_ref(), nfc);
        assert_eq!(normalize_nfc(nfc).as_ref(), nfc);
        assert_eq!(fold_case_nfc(nfd), fold_case_nfc(nfc));
        assert_eq!(fold_case_nfc("CAFE\u{0301}.txt"), fold_case_nfc(nfc));
        assert_eq!(fold_case_nfc("CAF\u{00c9}.txt"), fold_case_nfc(nfc));

        // Verify portable normalizer matches too.
        assert_eq!(portable::normalize_nfc(nfd).as_ref(), nfc);
        // Hangul NFD (ᄒ + ᅡ + ᆫ) -> NFC (한, U+D55C)
        let hangul_nfd = "\u{1112}\u{1161}\u{11AB}";
        let hangul_nfc = "\u{D55C}";
        assert_eq!(normalize_nfc(hangul_nfd).as_ref(), hangul_nfc);
        assert_eq!(portable::normalize_nfc(hangul_nfd).as_ref(), hangul_nfc);
    }
}
