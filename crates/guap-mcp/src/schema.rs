use std::collections::BTreeSet;

use serde_json::{Number, Value};

use crate::McpToolError;

/// Validates a JSON `instance` against a pure-Rust JSON Schema subset.
///
/// Supported keywords:
/// - `type` (string or array of strings: `"string"`, `"integer"`, `"number"`,
///   `"boolean"`, `"array"`, `"object"`, `"null"`)
/// - `enum`
/// - `minimum`, `maximum` (exact integer comparison when both bound and value are integral)
/// - `minLength`, `maxLength` (Unicode scalar count via `.chars().count()`)
/// - `minItems`, `maxItems`, `items`
/// - `properties`, `required`, `additionalProperties` (`bool` or subschema object)
///
/// Explicit JSON `null` on optional (non-`required`) object properties is treated as absent,
/// whereas missing or explicit JSON `null` on `required` properties is rejected with
/// [`McpToolError::InvalidParams`].
pub fn validate_against_schema(schema: &Value, instance: &Value) -> Result<(), McpToolError> {
    validate_node(schema, instance, "$")
}

fn validate_node(schema: &Value, instance: &Value, path: &str) -> Result<(), McpToolError> {
    let obj = match schema {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => {
            return Err(McpToolError::InvalidParams(format!(
                "value at '{path}' is disallowed by schema"
            )));
        }
        Value::Object(map) => map,
        _ => return Ok(()),
    };

    if let Some(type_val) = obj.get("type") {
        validate_type(type_val, instance, path)?;
    }

    if let Some(Value::Array(allowed)) = obj.get("enum")
        && !allowed.contains(instance)
    {
        return Err(McpToolError::InvalidParams(format!(
            "value at '{path}' must be one of the allowed enum values"
        )));
    }

    match instance {
        Value::Number(num) => validate_number(obj, num, path)?,
        Value::String(s) => validate_string(obj, s, path)?,
        Value::Array(arr) => validate_array(obj, arr, path)?,
        Value::Object(map) => validate_object(obj, map, path)?,
        Value::Bool(_) | Value::Null => {}
    }

    Ok(())
}

fn validate_type(type_val: &Value, instance: &Value, path: &str) -> Result<(), McpToolError> {
    match type_val {
        Value::String(expected) => {
            if !matches_json_type(expected, instance) {
                return Err(McpToolError::InvalidParams(format!(
                    "expected type '{expected}' at '{path}', got {}",
                    json_type_name(instance)
                )));
            }
            Ok(())
        }
        Value::Array(types) => {
            let mut expected_names = Vec::with_capacity(types.len());
            for item in types {
                let Some(ty) = item.as_str() else {
                    return Err(McpToolError::InvalidParams(format!(
                        "invalid schema 'type' array entry at '{path}'"
                    )));
                };
                if matches_json_type(ty, instance) {
                    return Ok(());
                }
                expected_names.push(ty);
            }
            Err(McpToolError::InvalidParams(format!(
                "expected one of [{}] at '{path}', got {}",
                expected_names.join(", "),
                json_type_name(instance)
            )))
        }
        _ => Err(McpToolError::InvalidParams(format!(
            "invalid schema 'type' constraint at '{path}'"
        ))),
    }
}

fn matches_json_type(expected: &str, instance: &Value) -> bool {
    match expected {
        "string" => instance.is_string(),
        "integer" => matches!(instance, Value::Number(n) if n.is_i64() || n.is_u64()),
        "number" => instance.is_number(),
        "boolean" => instance.is_boolean(),
        "array" => instance.is_array(),
        "object" => instance.is_object(),
        "null" => instance.is_null(),
        _ => false,
    }
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn number_as_i128(n: &Number) -> Option<i128> {
    if let Some(i) = n.as_i64() {
        Some(i128::from(i))
    } else {
        n.as_u64().map(i128::from)
    }
}

fn validate_number(obj: &serde_json::Map<String, Value>, num: &Number, path: &str) -> Result<(), McpToolError> {
    if let Some(Value::Number(min)) = obj.get("minimum") {
        let too_small = match (number_as_i128(num), number_as_i128(min)) {
            (Some(v), Some(b)) => v < b,
            _ => match (num.as_f64(), min.as_f64()) {
                (Some(v), Some(b)) => v < b,
                _ => false,
            },
        };
        if too_small {
            return Err(McpToolError::InvalidParams(format!(
                "value {num} at '{path}' is less than minimum {min}"
            )));
        }
    }

    if let Some(Value::Number(max)) = obj.get("maximum") {
        let too_large = match (number_as_i128(num), number_as_i128(max)) {
            (Some(v), Some(b)) => v > b,
            _ => match (num.as_f64(), max.as_f64()) {
                (Some(v), Some(b)) => v > b,
                _ => false,
            },
        };
        if too_large {
            return Err(McpToolError::InvalidParams(format!(
                "value {num} at '{path}' exceeds maximum {max}"
            )));
        }
    }

    Ok(())
}

fn validate_string(obj: &serde_json::Map<String, Value>, s: &str, path: &str) -> Result<(), McpToolError> {
    let char_len = s.chars().count() as u64;
    if let Some(min_len) = obj.get("minLength").and_then(Value::as_u64)
        && char_len < min_len
    {
        return Err(McpToolError::InvalidParams(format!(
            "string at '{path}' length {char_len} is less than minLength {min_len}"
        )));
    }
    if let Some(max_len) = obj.get("maxLength").and_then(Value::as_u64)
        && char_len > max_len
    {
        return Err(McpToolError::InvalidParams(format!(
            "string at '{path}' length {char_len} exceeds maxLength {max_len}"
        )));
    }
    Ok(())
}

fn validate_array(obj: &serde_json::Map<String, Value>, arr: &[Value], path: &str) -> Result<(), McpToolError> {
    let len = arr.len() as u64;
    if let Some(min_items) = obj.get("minItems").and_then(Value::as_u64)
        && len < min_items
    {
        return Err(McpToolError::InvalidParams(format!(
            "array at '{path}' has {len} items, fewer than minItems {min_items}"
        )));
    }
    if let Some(max_items) = obj.get("maxItems").and_then(Value::as_u64)
        && len > max_items
    {
        return Err(McpToolError::InvalidParams(format!(
            "array at '{path}' has {len} items, exceeding maxItems {max_items}"
        )));
    }
    if let Some(item_schema) = obj.get("items")
        && (item_schema.is_object() || item_schema.is_boolean())
    {
        for (idx, item) in arr.iter().enumerate() {
            let item_path = format!("{path}[{idx}]");
            validate_node(item_schema, item, &item_path)?;
        }
    }
    Ok(())
}

fn validate_object(
    obj: &serde_json::Map<String, Value>,
    instance_map: &serde_json::Map<String, Value>,
    path: &str,
) -> Result<(), McpToolError> {
    let mut required_keys: BTreeSet<&str> = BTreeSet::new();
    if let Some(Value::Array(req_arr)) = obj.get("required") {
        for req in req_arr.iter().filter_map(Value::as_str) {
            required_keys.insert(req);
            if matches!(instance_map.get(req), None | Some(Value::Null)) {
                let cpath = child_path(path, req);
                return Err(McpToolError::InvalidParams(format!(
                    "missing or null required property '{cpath}'"
                )));
            }
        }
    }

    let props = obj.get("properties").and_then(Value::as_object);
    let addl = obj.get("additionalProperties");

    for (key, val) in instance_map {
        let cpath = child_path(path, key);
        if let Some(prop_schema) = props.and_then(|p| p.get(key.as_str())) {
            if val.is_null() && !required_keys.contains(key.as_str()) {
                continue;
            }
            validate_node(prop_schema, val, &cpath)?;
        } else {
            match addl {
                Some(Value::Bool(false)) => {
                    return Err(McpToolError::InvalidParams(format!(
                        "unexpected additional property '{cpath}'"
                    )));
                }
                Some(Value::Bool(true)) | None => {}
                Some(sub @ Value::Object(_)) => {
                    validate_node(sub, val, &cpath)?;
                }
                Some(_) => {}
            }
        }
    }

    Ok(())
}

fn child_path(parent: &str, key: &str) -> String {
    if parent == "$" {
        format!("$.{key}")
    } else {
        format!("{parent}.{key}")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn validates_required_and_optional_null_semantics() {
        let schema = json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "label": { "type": "string", "minLength": 1 }
            },
            "required": ["path"],
            "additionalProperties": false
        });

        // Missing required fails
        assert!(matches!(
            validate_against_schema(&schema, &json!({})),
            Err(McpToolError::InvalidParams(_))
        ));

        // Explicit null on required fails
        assert!(matches!(
            validate_against_schema(&schema, &json!({ "path": null })),
            Err(McpToolError::InvalidParams(_))
        ));

        // Explicit null on optional is treated as absent
        validate_against_schema(&schema, &json!({ "path": "C:\\tmp", "label": null }))
            .expect("optional null property should be accepted");

        // Extra null key still rejected under additionalProperties: false
        assert!(matches!(
            validate_against_schema(&schema, &json!({ "path": "C:\\tmp", "extra": null })),
            Err(McpToolError::InvalidParams(_))
        ));
    }

    #[test]
    fn validates_types_union_enum_and_integer_vs_number() {
        let schema = json!({
            "type": "object",
            "properties": {
                "count": { "type": "integer" },
                "ratio": { "type": "number" },
                "sort": { "type": ["string", "array"] },
                "mode": { "type": "string", "enum": ["fast", "safe"] },
                "flag": { "type": "boolean" },
                "empty": { "type": "null" }
            }
        });

        validate_against_schema(
            &schema,
            &json!({
                "count": 5,
                "ratio": 1.5,
                "sort": "name",
                "mode": "fast",
                "flag": true
            }),
        )
        .expect("valid types pass");

        validate_against_schema(&schema, &json!({ "sort": ["a", "b"], "ratio": 2 })).expect("union array passes");

        // integer rejects float literals like 1.0 and 1.5
        for bad_int in [
            json!({ "count": 1.0 }),
            json!({ "count": 1.5 }),
            json!({ "count": "5" }),
        ] {
            assert!(matches!(
                validate_against_schema(&schema, &bad_int),
                Err(McpToolError::InvalidParams(_))
            ));
        }

        // union type rejects unmatching type
        assert!(matches!(
            validate_against_schema(&schema, &json!({ "sort": 42 })),
            Err(McpToolError::InvalidParams(_))
        ));

        // enum rejects unknown value
        assert!(matches!(
            validate_against_schema(&schema, &json!({ "mode": "turbo" })),
            Err(McpToolError::InvalidParams(_))
        ));
    }

    #[test]
    fn validates_numeric_string_and_array_bounds() {
        let schema = json!({
            "type": "object",
            "properties": {
                "port": { "type": "integer", "minimum": 1, "maximum": 4_294_967_295u64 },
                "offset": { "type": "integer", "minimum": -10, "maximum": 10 },
                "weight": { "type": "number", "minimum": 0.5, "maximum": 1.5 },
                "name": { "type": "string", "minLength": 2, "maxLength": 3 },
                "tags": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 2,
                    "items": { "type": "string", "minLength": 1 }
                }
            }
        });

        // Unicode char count: "éa" is 2 chars (3 UTF-8 bytes)
        validate_against_schema(
            &schema,
            &json!({
                "port": 4_294_967_295u64,
                "offset": -10,
                "weight": 0.5,
                "name": "éa",
                "tags": ["ok"]
            }),
        )
        .expect("exact bounds and unicode char lengths pass");

        // Too small / large numbers
        assert!(validate_against_schema(&schema, &json!({ "port": 0 })).is_err());
        assert!(validate_against_schema(&schema, &json!({ "port": 4_294_967_296u64 })).is_err());
        assert!(validate_against_schema(&schema, &json!({ "offset": -11 })).is_err());
        assert!(validate_against_schema(&schema, &json!({ "weight": 0.49 })).is_err());
        assert!(validate_against_schema(&schema, &json!({ "weight": 1.51 })).is_err());

        // String length uses Unicode chars (not UTF-8 bytes): "é" is 1 char (< minLength 2)
        assert!(validate_against_schema(&schema, &json!({ "name": "é" })).is_err());
        assert!(validate_against_schema(&schema, &json!({ "name": "abcd" })).is_err());

        // Array bounds and item schema
        assert!(validate_against_schema(&schema, &json!({ "tags": [] })).is_err());
        assert!(validate_against_schema(&schema, &json!({ "tags": ["a", "b", "c"] })).is_err());
        assert!(validate_against_schema(&schema, &json!({ "tags": [""] })).is_err());
        assert!(validate_against_schema(&schema, &json!({ "tags": [123] })).is_err());
    }

    #[test]
    fn validates_additional_properties_bool_and_subschema() {
        let subschema_obj = json!({
            "type": "object",
            "properties": {
                "script": { "type": "string" }
            },
            "required": ["script"],
            "additionalProperties": { "type": "string" }
        });

        validate_against_schema(&subschema_obj, &json!({ "script": "echo hi", "FOO": "bar" }))
            .expect("string additionalProperties accepted");

        assert!(
            validate_against_schema(&subschema_obj, &json!({ "script": "echo hi", "FOO": 123 })).is_err(),
            "non-string additionalProperties rejected"
        );

        let open_obj = json!({
            "type": "object",
            "properties": { "a": { "type": "string" } },
            "additionalProperties": true
        });
        validate_against_schema(&open_obj, &json!({ "a": "ok", "b": 999 })).expect("additionalProperties: true allows");
    }
}
