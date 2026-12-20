//! Pure-Rust YAML layer (no unsafe-libyaml) backed by maintained `saphyr-parser`.

use saphyr_parser::{Event, Parser, ScalarStyle};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, thiserror::Error)]
pub enum YamlError {
    #[error("YAML parse error: {0}")]
    Parse(String),
    #[error("YAML serialize error: {0}")]
    Serialize(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Sequence(Vec<Value>),
    Mapping(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_mapping(&self) -> Option<&BTreeMap<String, Value>> {
        if let Value::Mapping(m) = self {
            Some(m)
        } else {
            None
        }
    }
    pub fn as_sequence(&self) -> Option<&Vec<Value>> {
        if let Value::Sequence(s) = self {
            Some(s)
        } else {
            None
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        if let Value::String(s) = self {
            Some(s)
        } else {
            None
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        if let Value::Bool(b) = self {
            Some(*b)
        } else {
            None
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Float(f) => Some(*f),
            Value::Int(i) => Some(*i as f64),
            _ => None,
        }
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_mapping()?.get(key)
    }
}

impl Serialize for Value {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(b) => serializer.serialize_bool(*b),
            Value::Int(i) => serializer.serialize_i64(*i),
            Value::Float(f) => serializer.serialize_f64(*f),
            Value::String(s) => serializer.serialize_str(s),
            Value::Sequence(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for it in items {
                    seq.serialize_element(it)?;
                }
                seq.end()
            }
            Value::Mapping(map) => {
                let mut m = serializer.serialize_map(Some(map.len()))?;
                for (k, v) in map {
                    m.serialize_entry(k, v)?;
                }
                m.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Value;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("any YAML value")
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_none<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
                Deserialize::deserialize(d)
            }
            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(Value::Int(v))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(Value::Int(v as i64))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
                Ok(Value::Float(v))
            }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_string()))
            }
            fn visit_string<E>(self, v: String) -> Result<Value, E> {
                Ok(Value::String(v))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<Value>()? {
                    out.push(item);
                }
                Ok(Value::Sequence(out))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, Value>()? {
                    out.insert(k, v);
                }
                Ok(Value::Mapping(out))
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum Frame {
    Seq(Vec<Value>),
    Map(BTreeMap<String, Value>, Option<String>),
}

fn push_value(stack: &mut [Frame], root: &mut Option<Value>, v: Value) {
    if let Some(frame) = stack.last_mut() {
        match frame {
            Frame::Seq(items) => items.push(v),
            Frame::Map(map, pending_key) => {
                if let Some(key) = pending_key.take() {
                    map.insert(key, v);
                } else if let Value::String(s) = &v {
                    *pending_key = Some(s.clone());
                } else if let Value::Null = v {
                    // explicit null key: ignore
                } else {
                    *pending_key = Some(scalar_to_key(&v));
                }
            }
        }
    } else {
        *root = Some(v);
    }
}

fn scalar_to_key(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Null => "null".into(),
        _ => String::new(),
    }
}

fn parse_scalar(raw: &str, style: ScalarStyle) -> Value {
    if !matches!(style, ScalarStyle::Plain) {
        return Value::String(raw.to_string());
    }
    match raw {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => {
            if let Ok(i) = raw.parse::<i64>() {
                return Value::Int(i);
            }
            if raw.contains('.') || raw.contains('e') || raw.contains('E') {
                if let Ok(f) = raw.parse::<f64>() {
                    return Value::Float(f);
                }
            }
            Value::String(raw.to_string())
        }
    }
}

/// Parse YAML text into `Value` using saphyr-parser (pure Rust, no unsafe-libyaml).
pub fn from_str(text: &str) -> Result<Value, YamlError> {
    let mut parser = Parser::new_from_str(text);
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Value> = None;
    while let Some(res) = parser.next_event() {
        let (event, _span) = res.map_err(|e| YamlError::Parse(format!("{e:?}")))?;
        match event {
            Event::Scalar(val, style, _anchor, _tag) => {
                let v = parse_scalar(&val, style);
                push_value(&mut stack, &mut root, v);
            }
            Event::SequenceStart(_anchor, _tag) => stack.push(Frame::Seq(Vec::new())),
            Event::SequenceEnd => {
                if let Some(Frame::Seq(items)) = stack.pop() {
                    push_value(&mut stack, &mut root, Value::Sequence(items));
                }
            }
            Event::MappingStart(_anchor, _tag) => stack.push(Frame::Map(BTreeMap::new(), None)),
            Event::MappingEnd => {
                if let Some(Frame::Map(map, _)) = stack.pop() {
                    push_value(&mut stack, &mut root, Value::Mapping(map));
                }
            }
            Event::Alias(_) => push_value(&mut stack, &mut root, Value::Null),
            Event::Nothing
            | Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart(_)
            | Event::DocumentEnd => {}
        }
    }
    Ok(root.unwrap_or(Value::Null))
}

pub fn to_string<T: Serialize>(value: &T) -> Result<String, YamlError> {
    let v = serde_json::to_value(value).map_err(|e| YamlError::Serialize(e.to_string()))?;
    Ok(serialize_value(&json_to_yaml_value(v), 0))
}

pub fn from_value<T: DeserializeOwned>(value: Value) -> Result<T, YamlError> {
    let j = serde_json::to_value(&value).map_err(|e| YamlError::Serialize(e.to_string()))?;
    serde_json::from_value(j).map_err(|e| YamlError::Serialize(e.to_string()))
}

fn json_to_yaml_value(v: serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else if let Some(f) = n.as_f64() {
                Value::Float(f)
            } else {
                Value::String(n.to_string())
            }
        }
        serde_json::Value::String(s) => Value::String(s),
        serde_json::Value::Array(items) => {
            Value::Sequence(items.into_iter().map(json_to_yaml_value).collect())
        }
        serde_json::Value::Object(map) => Value::Mapping(
            map.into_iter()
                .map(|(k, v)| (k, json_to_yaml_value(v)))
                .collect(),
        ),
    }
}

fn yaml_quote(s: &str) -> String {
    if s.is_empty()
        || s.contains(['\n', '\r'])
        || s.starts_with([' ', '-', '?', '[', '{', '*', '&', '!', '%', '@', '`'])
        || matches!(s, "null" | "true" | "false")
        || s.parse::<f64>().is_ok()
    {
        serde_json::to_string(s).unwrap_or_else(|_| format!("{:?}", s))
    } else {
        s.to_string()
    }
}

fn serialize_value(v: &Value, indent: usize) -> String {
    let pad = " ".repeat(indent);
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::String(s) => yaml_quote(s),
        Value::Sequence(items) => {
            if items.is_empty() {
                return "[]".into();
            }
            let mut out = String::new();
            for item in items {
                match item {
                    Value::Mapping(map) if !map.is_empty() => {
                        let mut first = true;
                        for (k, val) in map {
                            if first {
                                out.push_str(&format!(
                                    "{pad}- {}: {}\n",
                                    yaml_quote(k),
                                    serialize_value(val, indent + 2).trim_start()
                                ));
                                first = false;
                            } else {
                                out.push_str(&format!(
                                    "{pad}  {}: {}\n",
                                    yaml_quote(k),
                                    serialize_value(val, indent + 2).trim_start()
                                ));
                            }
                        }
                    }
                    _ => out.push_str(&format!(
                        "{pad}- {}\n",
                        serialize_value(item, indent + 2).trim_start()
                    )),
                }
            }
            out
        }
        Value::Mapping(map) => {
            if map.is_empty() {
                return "{}".into();
            }
            let mut out = String::new();
            for (k, val) in map {
                match val {
                    Value::Mapping(m) if !m.is_empty() => out.push_str(&format!(
                        "{pad}{}:\n{}",
                        yaml_quote(k),
                        serialize_value(val, indent + 2)
                    )),
                    Value::Sequence(items) if !items.is_empty() => out.push_str(&format!(
                        "{pad}{}:\n{}",
                        yaml_quote(k),
                        serialize_value(val, indent + 2)
                    )),
                    _ => out.push_str(&format!(
                        "{pad}{}: {}\n",
                        yaml_quote(k),
                        serialize_value(val, indent + 2)
                    )),
                }
            }
            out
        }
    }
}
