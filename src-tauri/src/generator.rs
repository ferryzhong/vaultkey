use std::fmt;

use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::VaultError;

const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPERCASE_NO_AMBIGUOUS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWERCASE_NO_AMBIGUOUS: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
const DIGITS_NO_AMBIGUOUS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";

/// Curated 256-word EFF-style memorable wordlist (8 bits of entropy per word).
const WORDLIST: &[&str] = &[
    "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apex",
    "apricot", "arbor", "arrow", "aspen", "atlas", "aurora", "autumn", "avalanche",
    "badger", "bamboo", "banjo", "banyan", "barley", "basalt", "beacon", "beaver",
    "birch", "bison", "blossom", "boulder", "bramble", "breeze", "bridge", "brook",
    "cacao", "cactus", "cairn", "canopy", "canyon", "caribou", "cascade", "cedar",
    "chalet", "chisel", "cider", "cinder", "citrine", "clarity", "clover", "cobalt",
    "comet", "compass", "condor", "copper", "coral", "cougar", "crane", "creek",
    "crest", "crimson", "crocus", "crystal", "cypress", "dahlia", "dawn", "delta",
    "desert", "diadem", "dolphin", "drifter", "drizzle", "dune", "eagle", "eclipse",
    "eddy", "egret", "elder", "elm", "ember", "emerald", "equinox", "ermine",
    "estuary", "fable", "falcon", "fennel", "fern", "fjord", "flint", "flora",
    "flute", "forest", "fossil", "foxtrot", "fresco", "frost", "galaxy", "garnet",
    "gazelle", "gecko", "geyser", "ginger", "glacier", "glade", "granite", "grove",
    "harbor", "harvest", "hawk", "hazel", "heather", "helium", "heron", "hickory",
    "horizon", "ibex", "icicle", "iguana", "indigo", "inlet", "iris", "island",
    "ivory", "jackal", "jade", "jaguar", "jasmine", "jasper", "juniper", "kayak",
    "kestrel", "kettle", "kinetic", "koala", "lagoon", "lantern", "larch", "lark",
    "laurel", "lavender", "lemon", "leopard", "lichen", "lilac", "linden", "linnet",
    "lotus", "lunar", "lynx", "magma", "magnet", "magpie", "mango", "maple",
    "marble", "marigold", "marmot", "meadow", "mercury", "mesa", "meteor", "mica",
    "minnow", "mirage", "monarch", "monsoon", "mosaic", "moss", "mulberry", "myrtle",
    "narwhal", "nebula", "nectar", "nettle", "nimbus", "nutmeg", "oasis", "obsidian",
    "ocelot", "ochre", "olive", "onyx", "opal", "orchid", "oriole", "osprey",
    "otter", "owl", "pagoda", "paladin", "panther", "papaya", "pebble", "pelican",
    "pepper", "peridot", "petrel", "pewter", "phoenix", "pine", "plover", "polar",
    "poplar", "prism", "puffin", "puma", "quartz", "quasar", "quince", "quiver",
    "radish", "rapids", "raven", "redwood", "reef", "ridge", "ripple", "river",
    "robin", "rosewood", "rowan", "ruby", "saffron", "sage", "salmon", "sandal",
    "sapphire", "savanna", "sequoia", "shadow", "shale", "sierra", "silver", "skylark",
    "slate", "solstice", "sorrel", "sparrow", "spruce", "starling", "summit", "sundial",
    "sycamore", "tamarind", "tanager", "tempest", "thistle", "timber", "topaz", "zephyr",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PasswordMode {
    Random,
    Passphrase,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordOptions {
    pub mode: PasswordMode,
    // Random password options
    #[serde(default = "default_length")]
    pub length: usize,
    #[serde(default = "default_true")]
    pub uppercase: bool,
    #[serde(default = "default_true")]
    pub lowercase: bool,
    #[serde(default = "default_true")]
    pub digits: bool,
    #[serde(default = "default_true")]
    pub symbols: bool,
    #[serde(default)]
    pub exclude_ambiguous: bool,
    // Passphrase options
    #[serde(default = "default_word_count")]
    pub word_count: usize,
    #[serde(default = "default_separator")]
    pub separator: String,
    #[serde(default = "default_true")]
    pub capitalize: bool,
    #[serde(default = "default_true")]
    pub include_number: bool,
}

fn default_length() -> usize {
    20
}
fn default_word_count() -> usize {
    5
}
fn default_separator() -> String {
    "-".to_string()
}
fn default_true() -> bool {
    true
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            mode: PasswordMode::Random,
            length: default_length(),
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            word_count: default_word_count(),
            separator: default_separator(),
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrengthReport {
    pub entropy_bits: f64,
    pub score: u8, // 0 = very weak, 1 = weak, 2 = fair, 3 = strong, 4 = very strong
    pub label: String,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GeneratedPassword {
    pub value: String,
    #[zeroize(skip)]
    pub strength: StrengthReport,
}

impl fmt::Debug for GeneratedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedPassword")
            .field("value", &"[REDACTED]")
            .field("strength", &self.strength)
            .finish()
    }
}

pub fn strength_from_entropy(entropy_bits: f64) -> StrengthReport {
    let rounded = (entropy_bits * 10.0).round() / 10.0;
    let (score, label) = if rounded < 36.0 {
        (0, "Very Weak")
    } else if rounded < 52.0 {
        (1, "Weak")
    } else if rounded < 72.0 {
        (2, "Fair")
    } else if rounded < 96.0 {
        (3, "Strong")
    } else {
        (4, "Very Strong")
    };
    StrengthReport {
        entropy_bits: rounded,
        score,
        label: label.to_string(),
    }
}

const COMMON_WEAK_TOKENS: &[&str] = &[
    "password", "passw0rd", "passcode", "passphrase", "qwerty", "qwertyuiop",
    "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm", "qazwsx", "admin", "administrator",
    "welcome", "letmein", "iloveyou", "monkey", "dragon", "football", "baseball",
    "sunshine", "princess", "master", "shadow", "superman", "trustno", "changeme",
    "default", "secret", "vaultkey", "login", "guest", "root", "test", "user",
    "google", "github", "apple", "microsoft", "windows", "000000", "111111",
    "123456", "12345678", "654321", "abcdef",
];

fn normalize_leetspeak(input: &str) -> String {
    input
        .chars()
        .map(|ch| match ch.to_ascii_lowercase() {
            '@' | '4' => 'a',
            '0' => 'o',
            '1' | '!' | '|' => 'i',
            '3' => 'e',
            '5' | '$' => 's',
            '7' => 't',
            '8' => 'b',
            other => other,
        })
        .collect()
}

/// Counts characters belonging to ascending/descending sequential runs (e.g. `1234`, `abcd`, `9876`).
fn sequential_run_excess(chars: &[char]) -> usize {
    if chars.len() < 3 {
        return 0;
    }
    let mut excess = 0usize;
    let mut i = 0;
    while i + 2 < chars.len() {
        let a = chars[i].to_ascii_lowercase() as i32;
        let b = chars[i + 1].to_ascii_lowercase() as i32;
        let diff = b - a;
        if (diff == 1 || diff == -1)
            && chars[i].is_ascii_alphanumeric()
            && chars[i + 1].is_ascii_alphanumeric()
        {
            let mut run_len = 2;
            while i + run_len < chars.len()
                && chars[i + run_len].is_ascii_alphanumeric()
                && (chars[i + run_len].to_ascii_lowercase() as i32)
                    - (chars[i + run_len - 1].to_ascii_lowercase() as i32)
                    == diff
            {
                run_len += 1;
            }
            if run_len >= 3 {
                excess += run_len - 1;
                i += run_len;
                continue;
            }
        }
        i += 1;
    }
    excess
}

/// Estimates practical entropy for a user-entered password, penalizing repetition,
/// sequential runs, keyboard patterns, and common dictionary/l33tspeak words.
pub fn estimate_password_strength(password: &str) -> StrengthReport {
    if password.is_empty() || password.trim().is_empty() {
        return strength_from_entropy(0.0);
    }

    let chars: Vec<char> = password.chars().collect();
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut has_unicode = false;

    for &ch in &chars {
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch.is_ascii() {
            has_symbol = true;
        } else {
            has_unicode = true;
        }
    }

    let mut pool: f64 = 0.0;
    if has_lower {
        pool += 26.0;
    }
    if has_upper {
        pool += 26.0;
    }
    if has_digit {
        pool += 10.0;
    }
    if has_symbol {
        pool += 32.0;
    }
    if has_unicode {
        pool += 64.0;
    }

    let char_count = chars.len() as f64;
    let seq_excess = sequential_run_excess(&chars) as f64;

    // Detect repeated block patterns (e.g. "abcabcabc")
    let mut repeat_penalty = 0.0f64;
    for period in 1..=(chars.len() / 2) {
        if chars.len() % period == 0 && chars.iter().enumerate().all(|(i, &c)| c == chars[i % period]) {
            repeat_penalty = (chars.len() - period) as f64;
            break;
        }
    }

    // Detect common dictionary / keyboard tokens (including simple l33tspeak substitutions)
    let lower = password.to_ascii_lowercase();
    let deleet = normalize_leetspeak(password);
    let mut matched_token_len = 0usize;
    for &token in COMMON_WEAK_TOKENS {
        if token.len() >= 4 && (lower.contains(token) || deleet.contains(token)) {
            matched_token_len = matched_token_len.max(token.len());
        }
    }

    let mut effective_len = (char_count - seq_excess - repeat_penalty).max(1.0);
    if matched_token_len > 0 {
        // A common dictionary word contributes far less entropy than random characters
        effective_len = (effective_len - (matched_token_len as f64 - 2.0)).max(1.5);
    }

    let raw_entropy = if pool > 1.0 {
        effective_len * pool.log2()
    } else {
        0.0
    };

    // Penalize excessive repetition (e.g. "aaaaaaaaaaaa")
    let unique_chars = {
        let mut sorted = chars.clone();
        sorted.sort_unstable();
        sorted.dedup();
        sorted.len() as f64
    };
    let uniqueness_factor = (unique_chars / char_count).clamp(0.2, 1.0);
    let mut adjusted = raw_entropy * (0.35 + 0.65 * uniqueness_factor);

    // If a common weak word covers at least half the password (e.g. "Password123!"),
    // cap the score below "Fair" so users are warned not to rely on it.
    if matched_token_len > 0 && (matched_token_len as f64) / char_count >= 0.5 {
        adjusted = adjusted.min(34.0);
    }

    strength_from_entropy(adjusted)
}

pub fn generate_password(options: &PasswordOptions) -> Result<GeneratedPassword, VaultError> {
    match options.mode {
        PasswordMode::Random => generate_random_password(options),
        PasswordMode::Passphrase => generate_passphrase(options),
    }
}

fn generate_random_password(options: &PasswordOptions) -> Result<GeneratedPassword, VaultError> {
    let length = options.length.clamp(6, 128);
    let mut pools: Vec<&[u8]> = Vec::new();

    if options.uppercase {
        pools.push(if options.exclude_ambiguous {
            UPPERCASE_NO_AMBIGUOUS
        } else {
            UPPERCASE
        });
    }
    if options.lowercase {
        pools.push(if options.exclude_ambiguous {
            LOWERCASE_NO_AMBIGUOUS
        } else {
            LOWERCASE
        });
    }
    if options.digits {
        pools.push(if options.exclude_ambiguous {
            DIGITS_NO_AMBIGUOUS
        } else {
            DIGITS
        });
    }
    if options.symbols {
        pools.push(SYMBOLS);
    }

    if pools.is_empty() {
        return Err(VaultError::InvalidInput(
            "Select at least one character set".into(),
        ));
    }

    let mut combined: Vec<u8> = Vec::new();
    for pool in &pools {
        combined.extend_from_slice(pool);
    }

    let mut rng = OsRng;
    let mut chars: Vec<u8> = Vec::with_capacity(length);

    // Guarantee at least one character from each enabled pool
    for pool in &pools {
        if chars.len() < length {
            let idx = rng.gen_range(0..pool.len());
            chars.push(pool[idx]);
        }
    }

    while chars.len() < length {
        let idx = rng.gen_range(0..combined.len());
        chars.push(combined[idx]);
    }

    chars.shuffle(&mut rng);

    let value = String::from_utf8(chars)
        .map_err(|e| VaultError::Crypto(format!("Generated password UTF-8 error: {e}")))?;

    let entropy = (length as f64) * (combined.len() as f64).log2();
    Ok(GeneratedPassword {
        value,
        strength: strength_from_entropy(entropy),
    })
}

fn generate_passphrase(options: &PasswordOptions) -> Result<GeneratedPassword, VaultError> {
    let word_count = options.word_count.clamp(3, 12);
    let mut rng = OsRng;
    let mut words: Vec<String> = Vec::with_capacity(word_count);

    for _ in 0..word_count {
        let idx = rng.gen_range(0..WORDLIST.len());
        let raw = WORDLIST[idx];
        let formatted = if options.capitalize {
            let mut c = raw.chars();
            match c.next() {
                None => String::new(),
                Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
            }
        } else {
            raw.to_string()
        };
        words.push(formatted);
    }

    let mut entropy = (word_count as f64) * (WORDLIST.len() as f64).log2();

    if options.include_number {
        let num: u16 = rng.gen_range(10..1000);
        let pos = rng.gen_range(0..words.len());
        words[pos].push_str(&num.to_string());
        entropy += (990.0_f64).log2();
    }

    let sep = if options.separator.len() > 3 {
        "-"
    } else {
        options.separator.as_str()
    };

    Ok(GeneratedPassword {
        value: words.join(sep),
        strength: strength_from_entropy(entropy),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_password_respects_length_and_charsets() {
        let opts = PasswordOptions {
            mode: PasswordMode::Random,
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
            ..Default::default()
        };

        let result = generate_password(&opts).unwrap();
        assert_eq!(result.value.len(), 24);
        assert!(result.value.chars().any(|c| c.is_ascii_uppercase()));
        assert!(result.value.chars().any(|c| c.is_ascii_lowercase()));
        assert!(result.value.chars().any(|c| c.is_ascii_digit()));
        assert!(result.value.chars().any(|c| SYMBOLS.contains(&(c as u8))));
        assert!(!result.value.contains('0'));
        assert!(!result.value.contains('O'));
        assert!(!result.value.contains('l'));
        assert!(!result.value.contains('I'));
        assert!(result.strength.score >= 3);
    }

    #[test]
    fn passphrase_generates_expected_words() {
        let opts = PasswordOptions {
            mode: PasswordMode::Passphrase,
            word_count: 5,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
            ..Default::default()
        };

        let result = generate_password(&opts).unwrap();
        let parts: Vec<&str> = result.value.split('-').collect();
        assert_eq!(parts.len(), 5);
        assert!(parts.iter().any(|p| p.chars().any(|c| c.is_ascii_digit())));
    }

    #[test]
    fn rejects_empty_charset_selection() {
        let opts = PasswordOptions {
            mode: PasswordMode::Random,
            uppercase: false,
            lowercase: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        assert!(matches!(
            generate_password(&opts),
            Err(VaultError::InvalidInput(_))
        ));
    }

    #[test]
    fn strength_estimator_distinguishes_weak_and_strong() {
        let weak = estimate_password_strength("123456");
        let repeated = estimate_password_strength("aaaaaaaaaaaaaaaa");
        let dict_common = estimate_password_strength("Password123!");
        let dict_leet = estimate_password_strength("P@ssw0rd!23");
        let keyboard = estimate_password_strength("Qwerty12345!");
        let spaces = estimate_password_strength("        ");
        let repeated_block = estimate_password_strength("Ab1!Ab1!Ab1!");
        let strong = estimate_password_strength("Tr0ub4dor&3-Cobalt!92");

        assert!(weak.score <= 1);
        assert!(dict_common.score <= 1, "Password123! must not be rated Fair/Strong: {dict_common:?}");
        assert!(dict_leet.score <= 1, "P@ssw0rd!23 must not be rated Fair/Strong: {dict_leet:?}");
        assert!(keyboard.score <= 1, "Qwerty12345! must not be rated Fair/Strong: {keyboard:?}");
        assert_eq!(spaces.score, 0);
        assert!(repeated_block.score <= 1);
        assert!(repeated.score < strong.score);
        assert!(strong.score >= 3);
    }
}
