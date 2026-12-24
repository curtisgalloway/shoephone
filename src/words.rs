// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-FileCopyrightText: 2013-2016 Pavol Rusnak
// SPDX-License-Identifier: Apache-2.0 AND MIT
//! The words match codes are made of.
//!
//! A selection from the BIP-39 English word list (MIT), which has common
//! words only and no two that begin with the same four letters. These are the
//! ones that name something easy to picture, have four to six letters so that
//! two fit on one line of a phone, and do not read as an instruction or a
//! threat beside an approval.

/// 512 words, so nine random bits pick one uniformly.
pub(crate) const WORDS: [&str; 512] = [
    "actor", "album", "alley", "anchor", "angle", "animal", "apple", "april", "arch", "arctic",
    "arena", "armor", "arrow", "artist", "atom", "august", "autumn", "axis", "bacon", "badge",
    "ball", "bamboo", "banana", "banner", "barrel", "basket", "beach", "bean", "bench", "bike",
    "bird", "blouse", "blue", "board", "boat", "book", "bounce", "brass", "brave", "bread",
    "breeze", "brick", "bridge", "bright", "bronze", "broom", "brown", "brush", "bubble", "buddy",
    "bulb", "bundle", "burger", "butter", "cabin", "cable", "cactus", "cage", "cake", "camera",
    "camp", "canal", "candy", "canoe", "canvas", "canyon", "carbon", "card", "cargo", "carpet",
    "cart", "castle", "cattle", "cave", "celery", "cement", "cereal", "chair", "chalk", "cheese",
    "chef", "cherry", "chest", "chief", "circle", "city", "clay", "cliff", "clinic", "clock",
    "cloth", "cloud", "clown", "coach", "coast", "coffee", "coil", "coin", "color", "column",
    "comic", "cook", "copper", "coral", "corn", "cotton", "couch", "coyote", "cradle", "craft",
    "crane", "crater", "cream", "creek", "cube", "curve", "cycle", "dance", "dawn", "deer",
    "desert", "desk", "dial", "diary", "dice", "diesel", "dinner", "dish", "doctor", "doll",
    "donkey", "door", "dove", "dragon", "drama", "dream", "dress", "drift", "drum", "duck", "dune",
    "dust", "eagle", "earth", "echo", "eight", "engine", "fabric", "family", "farm", "fence",
    "fiber", "field", "film", "fire", "fish", "flag", "flame", "flavor", "float", "flock", "floor",
    "flower", "fluid", "foam", "focus", "foil", "food", "forest", "fork", "forum", "fossil",
    "frame", "fresh", "friend", "fringe", "frog", "frost", "frozen", "fruit", "fuel", "gadget",
    "galaxy", "game", "garage", "garden", "garlic", "gate", "giant", "ginger", "glass", "globe",
    "glove", "glow", "goat", "gold", "goose", "gown", "grain", "grape", "grass", "green", "guide",
    "guitar", "hammer", "harbor", "hawk", "heart", "helmet", "hero", "hill", "hobby", "hockey",
    "home", "honey", "hood", "hope", "horn", "horse", "hotel", "humor", "hybrid", "icon", "indoor",
    "insect", "iron", "island", "ivory", "jacket", "jaguar", "jazz", "jeans", "jelly", "jewel",
    "judge", "juice", "jungle", "junior", "kite", "kitten", "kiwi", "label", "ladder", "lake",
    "lamp", "laptop", "lava", "lawn", "leader", "leaf", "lemon", "lens", "letter", "light", "lion",
    "liquid", "lizard", "lounge", "lumber", "lunar", "lunch", "lyrics", "magic", "magnet",
    "mammal", "mango", "maple", "marble", "march", "marine", "market", "mask", "meadow", "medal",
    "melody", "memory", "menu", "merry", "metal", "milk", "mirror", "mobile", "model", "monkey",
    "moon", "motor", "mouse", "movie", "muffin", "museum", "music", "napkin", "nature", "nest",
    "night", "noodle", "novel", "nurse", "ocean", "olive", "onion", "opera", "orange", "orbit",
    "organ", "oval", "oven", "oxygen", "oyster", "paddle", "page", "palace", "palm", "panda",
    "panel", "paper", "parade", "park", "parrot", "party", "patch", "path", "patrol", "peanut",
    "pear", "pencil", "pepper", "phone", "photo", "piano", "picnic", "pigeon", "pilot", "pink",
    "pipe", "pizza", "planet", "plate", "poem", "polar", "pole", "pond", "pony", "pool", "potato",
    "powder", "prize", "pupil", "puppy", "purse", "puzzle", "quiz", "rabbit", "rack", "radar",
    "radio", "rail", "rain", "ranch", "raven", "razor", "ribbon", "rice", "ridge", "ring",
    "ripple", "river", "road", "robot", "rocket", "roof", "rookie", "room", "rose", "round",
    "royal", "rubber", "runway", "saddle", "sail", "salad", "salmon", "salon", "salt", "sand",
    "sauce", "school", "scout", "screen", "season", "seed", "seven", "shadow", "shell", "shield",
    "ship", "shoe", "shop", "shrimp", "silk", "silver", "siren", "skate", "sketch", "skirt",
    "slide", "smile", "snack", "snow", "soap", "soccer", "sock", "soda", "soft", "solar", "solid",
    "song", "soup", "space", "speed", "sphere", "spice", "spider", "spike", "spirit", "spoon",
    "sport", "spot", "spray", "spring", "square", "stable", "stairs", "stamp", "steak", "steel",
    "stem", "stereo", "stone", "stool", "story", "stove", "street", "subway", "sugar", "suit",
    "summer", "sunny", "sunset", "swamp", "sweet", "swing", "symbol", "syrup", "tank", "taxi",
    "tennis", "tent", "three", "ticket", "tide", "tiger", "timber", "toast", "tomato", "tone",
    "tool", "torch", "tower", "town", "train", "tray", "tree", "trophy", "truck", "tube", "tuna",
    "tunnel", "turkey", "turtle", "twelve", "twenty", "valley", "valve", "vapor", "vault",
    "velvet", "video", "violin", "vivid", "voyage", "wagon", "wall", "walnut", "wave", "whale",
    "wheat", "wheel", "window", "wing", "winner", "winter", "wire", "wisdom", "wolf", "wood",
    "wool", "world", "yard", "yellow", "zebra", "zone",
];

#[cfg(test)]
mod tests {
    use super::WORDS;
    use std::collections::HashSet;

    #[test]
    fn words_are_short_plain_and_told_apart_by_four_letters() {
        for w in WORDS {
            assert!((4..=6).contains(&w.len()), "{w}");
            assert!(w.bytes().all(|b| b.is_ascii_lowercase()), "{w}");
        }
        let starts: HashSet<&str> = WORDS.iter().map(|w| &w[..4]).collect();
        assert_eq!(starts.len(), WORDS.len());
    }
}
