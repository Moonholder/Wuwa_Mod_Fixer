// src-core/src/config/schema/serde_helpers.rs
// Custom Serde deserializers supporting compact config.yml / config.json encodings.

use std::collections::HashMap;

use serde::Deserialize;

use super::{fixer_rules::TargetShapeKey, texture::DHashEntry};

pub fn deserialize_map_or_string<'de, D>(deserializer: D) -> Result<HashMap<u16, u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct MapOrStringVisitor;

    impl<'de> serde::de::Visitor<'de> for MapOrStringVisitor {
        type Value = HashMap<u16, u16>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a map of u16 to u16 or a compact comma-separated string of key:value pairs")
        }

        fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let mut values = HashMap::new();
            while let Some((k_str, v)) = map.next_entry::<String, u16>()? {
                if let Ok(k) = k_str.parse::<u16>() {
                    values.insert(k, v);
                }
            }
            Ok(values)
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            let mut values = HashMap::new();
            if v.is_empty() {
                return Ok(values);
            }
            for pair in v.split(',') {
                let mut parts = pair.split(':');
                if let (Some(k_str), Some(v_str)) = (parts.next(), parts.next()) {
                    let k = k_str.trim().parse::<u16>().map_err(serde::de::Error::custom)?;
                    let v = v_str.trim().parse::<u16>().map_err(serde::de::Error::custom)?;
                    values.insert(k, v);
                }
            }
            Ok(values)
        }
    }

    deserializer.deserialize_any(MapOrStringVisitor)
}

pub fn deserialize_option_map_or_string<'de, D>(deserializer: D) -> Result<Option<HashMap<u16, u16>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    struct Wrapper(#[serde(deserialize_with = "deserialize_map_or_string")] HashMap<u16, u16>);

    Option::<Wrapper>::deserialize(deserializer).map(|opt| opt.map(|w| w.0))
}

pub fn deserialize_option_multimap_or_string<'de, D>(
    deserializer: D,
) -> Result<Option<HashMap<u16, Vec<TargetShapeKey>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum ChannelVal {
        Num(u16),
        Str(String),
    }

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum OneOrManyChannel {
        One(ChannelVal),
        Many(Vec<ChannelVal>),
    }

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Str(String),
        Map(HashMap<String, OneOrManyChannel>),
    }

    let opt = Option::<Raw>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };

    let mut result: HashMap<u16, Vec<TargetShapeKey>> = HashMap::new();
    match raw {
        Raw::Str(s) => {
            if !s.is_empty() {
                for pair in s.split(',') {
                    let mut parts = pair.split(':');
                    if let (Some(k_str), Some(v_str)) = (parts.next(), parts.next()) {
                        let k = k_str.trim().parse::<u16>().map_err(serde::de::Error::custom)?;
                        let target = TargetShapeKey::parse(v_str).map_err(serde::de::Error::custom)?;
                        result.entry(k).or_default().push(target);
                    }
                }
            }
        }
        Raw::Map(m) => {
            for (k_str, v) in m {
                if let Ok(k) = k_str.parse::<u16>() {
                    let parse_val = |cv: ChannelVal| -> Result<TargetShapeKey, _> {
                        match cv {
                            ChannelVal::Num(n) => Ok(TargetShapeKey::from(n)),
                            ChannelVal::Str(s) => TargetShapeKey::parse(&s),
                        }
                    };
                    match v {
                        OneOrManyChannel::One(val) => {
                            if let Ok(target) = parse_val(val) {
                                result.entry(k).or_default().push(target);
                            }
                        }
                        OneOrManyChannel::Many(vec) => {
                            for val in vec {
                                if let Ok(target) = parse_val(val) {
                                    result.entry(k).or_default().push(target);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(Some(result))
}

pub fn deserialize_id_as_vec<'de, D>(deserializer: D) -> Result<Vec<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct IdVisitor;

    impl<'de> serde::de::Visitor<'de> for IdVisitor {
        type Value = Vec<u32>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a u32 or an array of u32")
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(vec![v as u32])
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(vec![v as u32])
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if let Ok(num) = v.parse::<u32>() {
                Ok(vec![num])
            } else {
                Ok(Vec::new())
            }
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut ids = Vec::new();
            while let Some(val) = seq.next_element::<u32>()? {
                ids.push(val);
            }
            Ok(ids)
        }
    }

    deserializer.deserialize_any(IdVisitor)
}

pub fn deserialize_dh_as_vec<'de, D>(deserializer: D) -> Result<Vec<DHashEntry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }

    let opt = Option::<OneOrMany>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(Vec::new());
    };
    let items = match raw {
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
    };
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        if item.trim().is_empty() {
            continue;
        }
        let parsed = DHashEntry::parse(&item).map_err(serde::de::Error::custom)?;
        if !entries.contains(&parsed) {
            entries.push(parsed);
        }
    }
    Ok(entries)
}

pub fn deserialize_opt_u32_or_vec<'de, D>(deserializer: D) -> Result<Option<Vec<u32>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum SlotVal {
        Num(u32),
        Str(String),
    }

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(SlotVal),
        Many(Vec<SlotVal>),
    }

    let opt = Option::<OneOrMany>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let parse_val = |v: SlotVal| -> Result<u32, D::Error> {
        match v {
            SlotVal::Num(n) => Ok(n),
            SlotVal::Str(s) => s.trim().parse::<u32>().map_err(serde::de::Error::custom),
        }
    };
    let slots = match raw {
        OneOrMany::One(v) => vec![parse_val(v)?],
        OneOrMany::Many(vs) => vs.into_iter().map(parse_val).collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Some(slots))
}

pub fn deserialize_binds_map<'de, D>(deserializer: D) -> Result<Option<HashMap<u32, Vec<u32>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum SlotVal {
        Num(u32),
        Str(String),
    }

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(SlotVal),
        Many(Vec<SlotVal>),
    }

    let opt = Option::<HashMap<String, OneOrMany>>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let parse_val = |v: SlotVal| -> Result<u32, D::Error> {
        match v {
            SlotVal::Num(n) => Ok(n),
            SlotVal::Str(s) => s.trim().parse::<u32>().map_err(serde::de::Error::custom),
        }
    };
    let mut out = HashMap::new();
    for (k, v) in raw {
        let cid = k.trim().parse::<u32>().map_err(serde::de::Error::custom)?;
        let slots = match v {
            OneOrMany::One(sv) => vec![parse_val(sv)?],
            OneOrMany::Many(vs) => vs.into_iter().map(parse_val).collect::<Result<Vec<_>, _>>()?,
        };
        out.insert(cid, slots);
    }
    Ok(Some(out))
}

pub fn deserialize_u8_from_str_or_num<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_uint_from_str_or_num::<u8, D>(deserializer, "a u8 integer or string representation of a number")
}

pub fn deserialize_u32_from_str_or_num<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_uint_from_str_or_num::<u32, D>(deserializer, "a u32 integer or string representation of a number")
}

pub fn deserialize_u16_from_str_or_num<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_uint_from_str_or_num::<u16, D>(deserializer, "a u16 integer or string representation of a number")
}

fn deserialize_uint_from_str_or_num<'de, T, D>(deserializer: D, expected: &'static str) -> Result<T, D::Error>
where
    T: TryFrom<u64> + TryFrom<i64> + std::str::FromStr,
    <T as TryFrom<u64>>::Error: std::fmt::Display,
    <T as TryFrom<i64>>::Error: std::fmt::Display,
    <T as std::str::FromStr>::Err: std::fmt::Display,
    D: serde::Deserializer<'de>,
{
    struct UintVisitor<T> {
        expected: &'static str,
        _marker: std::marker::PhantomData<T>,
    }

    impl<'de, T> serde::de::Visitor<'de> for UintVisitor<T>
    where
        T: TryFrom<u64> + TryFrom<i64> + std::str::FromStr,
        <T as TryFrom<u64>>::Error: std::fmt::Display,
        <T as TryFrom<i64>>::Error: std::fmt::Display,
        <T as std::str::FromStr>::Err: std::fmt::Display,
    {
        type Value = T;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str(self.expected)
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            T::try_from(v).map_err(serde::de::Error::custom)
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            T::try_from(v).map_err(serde::de::Error::custom)
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            v.trim().parse::<T>().map_err(serde::de::Error::custom)
        }
    }

    deserializer.deserialize_any(UintVisitor {
        expected,
        _marker: std::marker::PhantomData,
    })
}
