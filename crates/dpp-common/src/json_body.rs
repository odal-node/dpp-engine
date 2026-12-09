//! Request bodies read the way the API describes them.
//!
//! Serde's derived reader accepts more than a JSON object. Two rules it does not
//! enforce are written once here, for every route whose body must be one:
//!
//! - the body is a JSON object: serde's derived reader also takes a JSON array,
//!   member by member in order, so `["op1", "ES256"]` would read as a request;
//! - a member that is there is a value: serde calls a `deserialize_with` function
//!   only for a member the body holds, so [`present`] refuses a `null` there itself,
//!   as a data error, instead of reading it as an absent member.

use serde::de::{self, Deserializer, MapAccess, Visitor};

/// A request body that must be a JSON object. Use it as the extractor's type
/// argument, `Json<JsonObject<T>>`, and destructure it in the handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonObject<T>(pub T);

impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for JsonObject<T> {
    /// Serde's derived reader also takes a JSON array, member by member in order;
    /// this takes only an object.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectOnly<T>(std::marker::PhantomData<T>);

        impl<'de, T: serde::Deserialize<'de>> Visitor<'de> for ObjectOnly<T> {
            type Value = JsonObject<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(JsonObject)
            }
        }

        deserializer.deserialize_map(ObjectOnly(std::marker::PhantomData))
    }
}

/// Reads an `Option` member that is there as a value, for
/// `#[serde(default, deserialize_with = "dpp_common::json_body::present")]`.
///
/// Serde calls this only for a member the body holds, so a `null` there must not
/// be read as absent. It is refused here, as a data error, before `T` is asked: an
/// enum such as `KeyAlgorithm` would otherwise read a `null` as a syntax error, which
/// axum answers as `400` rather than `422`.
pub fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    match <Option<T> as serde::Deserialize<'de>>::deserialize(d)? {
        Some(value) => Ok(Some(value)),
        None => Err(serde::de::Error::custom(
            "null is not a value here: leave the member out instead",
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Probe {
        #[serde(default, deserialize_with = "present")]
        member: Option<String>,
    }

    #[test]
    fn an_array_is_refused_and_the_error_says_a_json_object() {
        for body in [json!([]), json!(["x"])] {
            let error = serde_json::from_value::<JsonObject<Probe>>(body.clone())
                .expect_err("an array is not an object");
            assert!(
                error.to_string().contains("a JSON object"),
                "{body}: {error}"
            );
        }
    }

    #[test]
    fn an_empty_object_reads_with_the_member_absent() {
        let probe = serde_json::from_value::<JsonObject<Probe>>(json!({})).expect("an object");
        assert_eq!(probe, JsonObject(Probe { member: None }));
    }

    #[test]
    fn a_string_member_reads_as_present() {
        let probe = serde_json::from_value::<JsonObject<Probe>>(json!({"member": "x"}))
            .expect("a string member");
        assert_eq!(
            probe,
            JsonObject(Probe {
                member: Some("x".into())
            })
        );
    }

    #[test]
    fn a_null_member_is_refused() {
        let error = serde_json::from_value::<JsonObject<Probe>>(json!({"member": null}))
            .expect_err("null is not a string");
        assert!(error.to_string().contains("null"), "{error}");
    }

    #[derive(Debug, Deserialize, PartialEq)]
    enum Choice {
        A,
    }

    #[derive(Debug, Deserialize)]
    struct EnumProbe {
        #[serde(default, deserialize_with = "present")]
        #[allow(dead_code)]
        member: Option<Choice>,
    }

    /// An enum reads a `null` as a syntax error, which axum answers as `400`; a `null`
    /// member is a data error (`422`), so it is refused by `present` itself.
    #[test]
    fn a_null_enum_member_is_refused_as_a_data_error() {
        let error = serde_json::from_str::<JsonObject<EnumProbe>>(r#"{"member": null}"#)
            .expect_err("null is not a value of the enum");
        assert_eq!(
            error.classify(),
            serde_json::error::Category::Data,
            "{error}"
        );
        assert!(error.to_string().contains("null"), "{error}");
    }

    #[test]
    fn an_unknown_member_is_refused_through_the_wrapper() {
        let error = serde_json::from_value::<JsonObject<Probe>>(json!({"other": "x"}))
            .expect_err("an unknown member is not a request");
        assert!(error.to_string().contains("other"), "{error}");
    }
}
