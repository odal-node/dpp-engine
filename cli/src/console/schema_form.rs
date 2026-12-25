//! A form made from a JSON Schema: a person fills in one member at a time and never
//! writes JSON.
//!
//! The schema of a product group comes from the node, so a member it gains is one the
//! form asks for, and nothing here knows one product group from another. The form
//! helps with what a schema says plainly: which members there are, which are needed,
//! their type and their fixed choices. Whether the whole is valid is the node's to
//! say, and the caller shows its answer and opens the form again.

use anyhow::Result;
use console::style;
use inquire::{Text, validator::Validation};
use serde_json::{Map, Number, Value, json};

use super::menu::{ask, choose};
use crate::stateless::render::plain;

/// What the person did with one value.
enum Answer {
    Unchanged,
    Set(Value),
    Remove,
}

/// A schema, and the document its `$ref`s point into.
#[derive(Clone, Copy)]
struct Schema<'a> {
    root: &'a Value,
    here: &'a Value,
}

impl<'a> Schema<'a> {
    /// `here`, or what its `$ref` names. A reference is always into the same
    /// document in the schemas a node serves.
    fn at(self, here: &'a Value) -> Self {
        let mut here = here;
        while let Some(target) = here["$ref"]
            .as_str()
            .and_then(|r| self.root.pointer(r.strip_prefix('#')?))
        {
            here = target;
        }
        Self {
            root: self.root,
            here,
        }
    }

    fn members(self) -> impl Iterator<Item = (&'a String, Self)> {
        self.here["properties"]
            .as_object()
            .into_iter()
            .flatten()
            .map(move |(name, member)| (name, self.at(member)))
    }

    fn needs(self, name: &str) -> bool {
        self.here["required"]
            .as_array()
            .is_some_and(|names| names.iter().any(|n| n == name))
    }

    /// The type, without the `null` that says a member may be left out.
    fn kind(self) -> &'a str {
        let one = |v: &'a Value| v.as_str().filter(|t| *t != "null");
        match &self.here["type"] {
            Value::Array(types) => types.iter().find_map(one).unwrap_or(""),
            kind => one(kind).unwrap_or(""),
        }
    }

    /// The first sentence of the description, short enough for one line.
    fn help(self) -> String {
        let text = self.here["description"].as_str().unwrap_or("");
        let sentence = text.split(". ").next().unwrap_or(text);
        shorten(&plain(sentence), 90)
    }
}

/// Let a person change `value` one member at a time. `done` is the line that ends the
/// form. Returns whether they chose it: `value` is what they left it as either way.
pub fn fill(
    title: &str,
    done: &str,
    schema: &Value,
    value: &mut Map<String, Value>,
) -> Result<bool> {
    fill_object(
        title,
        done,
        Schema {
            root: schema,
            here: schema,
        },
        value,
    )
}

/// The members of `schema` that `value` lacks and has to have, as a path each.
fn missing(schema: Schema<'_>, value: &Map<String, Value>) -> Vec<String> {
    let mut paths = Vec::new();
    for (name, member) in schema.members() {
        match value.get(name).filter(|v| !v.is_null()) {
            None if schema.needs(name) => paths.push(name.clone()),
            Some(Value::Object(inner)) if member.here["properties"].is_object() => paths.extend(
                missing(member, inner)
                    .into_iter()
                    .map(|path| format!("{name}.{path}")),
            ),
            _ => {}
        }
    }
    paths
}

struct Row {
    /// The member, or nothing for the line that ends the form.
    name: Option<String>,
    label: String,
}

impl std::fmt::Display for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.label)
    }
}

fn fill_object(
    title: &str,
    done: &str,
    schema: Schema<'_>,
    value: &mut Map<String, Value>,
) -> Result<bool> {
    // A fixed value is no question.
    for (name, member) in schema.members() {
        if let Some(fixed) = member.here.get("const") {
            value.insert(name.clone(), fixed.clone());
        }
    }
    let mut cursor = 0;
    loop {
        let mut names: Vec<&String> = schema
            .members()
            .filter(|(_, member)| member.here.get("const").is_none())
            .map(|(name, _)| name)
            .collect();
        names.sort_by_key(|name| !schema.needs(name));
        let mut rows = vec![Row {
            name: None,
            label: format!("✓ {done}"),
        }];
        rows.extend(names.into_iter().map(|name| Row {
            label: format!(
                "{} {name:<30} {}",
                if schema.needs(name) { "*" } else { " " },
                value.get(name).map_or_else(String::new, summary),
            ),
            name: Some(name.clone()),
        }));

        let picked = choose_from(&format!("{title}   (* needed)"), rows, cursor)?;
        let Some((at, row)) = picked else {
            return Ok(false);
        };
        let Some(name) = row.name else {
            let missing = missing(schema, value);
            if missing.is_empty() {
                return Ok(true);
            }
            println!(
                "\n  {} Still needed: {}\n",
                style("✗").red(),
                missing.join(", ")
            );
            continue;
        };
        cursor = at;
        let member = schema.at(&schema.here["properties"][name.as_str()]);
        match ask_value(&name, member, value.get(&name), schema.needs(&name))? {
            Answer::Unchanged => {}
            Answer::Set(new) => {
                value.insert(name, new);
            }
            Answer::Remove => {
                value.remove(&name);
            }
        }
    }
}

/// Pick a row, with the cursor where it was left, and say which one it was.
fn choose_from(title: &str, rows: Vec<Row>, cursor: usize) -> Result<Option<(usize, Row)>> {
    let cursor = cursor.min(rows.len() - 1);
    Ok(ask(inquire::Select::new(title, rows)
        .with_page_size(super::menu::PAGE)
        .with_starting_cursor(cursor)
        .with_help_message(
            "↑↓ to move · type to filter · ⏎ to fill in · Esc to leave without saving",
        )
        .raw_prompt())?
    .map(|picked| (picked.index, picked.value)))
}

const LEAVE_OUT: &str = "(leave out)";

fn ask_value(
    name: &str,
    schema: Schema<'_>,
    current: Option<&Value>,
    needed: bool,
) -> Result<Answer> {
    let current = current.filter(|v| !v.is_null());
    if let Some(kinds) = schema.here["oneOf"].as_array() {
        return ask_one_of(name, schema, kinds, current);
    }
    if let Some(values) = schema.here["enum"].as_array() {
        let mut options: Vec<String> = values.iter().filter_map(Value::as_str).map(plain).collect();
        return Ok(match ask_option(name, schema, &mut options, needed)? {
            None => Answer::Unchanged,
            Some(o) if o == LEAVE_OUT => Answer::Remove,
            Some(option) => Answer::Set(json!(option)),
        });
    }
    match schema.kind() {
        "object" if schema.here["properties"].is_object() => {
            let mut inner = current
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if !fill_object(name, "Done", schema, &mut inner)? {
                return Ok(Answer::Unchanged);
            }
            Ok(if inner.is_empty() {
                Answer::Remove
            } else {
                Answer::Set(Value::Object(inner))
            })
        }
        "array" => ask_list(name, schema, current),
        "boolean" => {
            let mut options = vec!["yes".to_owned(), "no".to_owned()];
            Ok(
                match ask_option(name, schema, &mut options, needed)?.as_deref() {
                    None => Answer::Unchanged,
                    Some(LEAVE_OUT) => Answer::Remove,
                    Some(yes) => Answer::Set(json!(yes == "yes")),
                },
            )
        }
        // The node refuses another spelling of a day without saying which field it was in.
        "string" if matches!(schema.here["format"].as_str(), Some("date" | "date-time")) => {
            let kind = schema.here["format"].as_str().unwrap_or("date");
            ask_text(name, schema, kind, current, needed)
        }
        kind => ask_text(name, schema, kind, current, needed),
    }
}

fn ask_option(
    name: &str,
    schema: Schema<'_>,
    options: &mut Vec<String>,
    needed: bool,
) -> Result<Option<String>> {
    if !needed {
        options.push(LEAVE_OUT.to_owned());
    }
    let help = schema.help();
    if !help.is_empty() {
        println!("  {}", style(help).dim());
    }
    choose(&format!("{name}:"), std::mem::take(options))
}

/// One of several shapes, each with a title: how a product is identified, for one.
fn ask_one_of<'a>(
    name: &str,
    schema: Schema<'a>,
    kinds: &'a [Value],
    current: Option<&Value>,
) -> Result<Answer> {
    let titles: Vec<String> = kinds
        .iter()
        .enumerate()
        .map(|(i, kind)| {
            kind["title"]
                .as_str()
                .map_or_else(|| format!("{}", i + 1), plain)
        })
        .collect();
    let Some(title) = choose(&format!("{name}:"), titles.clone())? else {
        return Ok(Answer::Unchanged);
    };
    let at = titles.iter().position(|t| *t == title).unwrap_or_default();
    let kind = schema.at(&kinds[at]);
    // What is there is of this shape when its fixed members say so. Otherwise the
    // form starts empty: a member of another shape has no place in this one.
    let mut inner = current
        .and_then(Value::as_object)
        .filter(|value| {
            kind.members()
                .filter_map(|(name, member)| Some((name, member.here.get("const")?)))
                .all(|(name, fixed)| value.get(name) == Some(fixed))
        })
        .cloned()
        .unwrap_or_default();
    Ok(if fill_object(name, "Done", kind, &mut inner)? {
        Answer::Set(Value::Object(inner))
    } else {
        Answer::Unchanged
    })
}

fn ask_list(name: &str, schema: Schema<'_>, current: Option<&Value>) -> Result<Answer> {
    const ADD: &str = "+ Add one";
    let entry = schema.at(&schema.here["items"]);
    let mut entries = current
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    loop {
        let mut rows = vec!["✓ Done".to_owned(), ADD.to_owned()];
        let fixed = rows.len();
        rows.extend(
            entries
                .iter()
                .enumerate()
                .map(|(i, e)| format!("{}. {}", i + 1, summary(e))),
        );
        let Some(row) = choose(&format!("{name}:"), rows.clone())? else {
            return Ok(Answer::Unchanged);
        };
        let at = rows.iter().position(|r| *r == row).unwrap_or_default();
        if at == 0 {
            return Ok(if entries.is_empty() {
                Answer::Remove
            } else {
                Answer::Set(Value::Array(entries))
            });
        }
        if row == ADD {
            if let Answer::Set(new) = ask_value(name, entry, None, true)? {
                entries.push(new);
            }
            continue;
        }
        let at = at - fixed;
        match choose(&row, vec!["Change", "Remove"])? {
            Some("Change") => {
                if let Answer::Set(new) = ask_value(name, entry, Some(&entries[at]), true)? {
                    entries[at] = new;
                }
            }
            Some(_) => {
                entries.remove(at);
            }
            None => {}
        }
    }
}

fn ask_text(
    name: &str,
    schema: Schema<'_>,
    kind: &str,
    current: Option<&Value>,
    needed: bool,
) -> Result<Answer> {
    let before = match current {
        Some(Value::String(text)) => text.clone(),
        Some(value) => value.to_string(),
        None => String::new(),
    };
    let label = format!("{name}:");
    let help = [
        schema.help(),
        "blank to leave out · Esc to go back".to_owned(),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" · ");
    let kind = kind.to_owned();
    let read = kind.clone();
    let typed = ask(Text::new(&label)
        .with_initial_value(&before)
        .with_help_message(&help)
        .with_validator(move |text: &str| {
            Ok(match parse(&read, text.trim()) {
                Ok(None) if needed => Validation::Invalid("This one is needed".into()),
                Ok(_) => Validation::Valid,
                Err(why) => Validation::Invalid(why.into()),
            })
        })
        .prompt())?;
    let Some(typed) = typed else {
        return Ok(Answer::Unchanged);
    };
    Ok(match parse(&kind, typed.trim()) {
        Ok(Some(value)) => Answer::Set(value),
        _ => Answer::Remove,
    })
}

/// `text` as a value of the schema type `kind`, or why it is not one. Nothing for a
/// blank text.
fn parse(kind: &str, text: &str) -> Result<Option<Value>, &'static str> {
    if text.is_empty() {
        return Ok(None);
    }
    match kind {
        "string" => Ok(json!(text)),
        "date" => text
            .parse::<chrono::NaiveDate>()
            .map(|day| json!(day.to_string()))
            .map_err(|_| "Enter a day as YYYY-MM-DD"),
        "date-time" => chrono::DateTime::parse_from_rfc3339(text)
            .map(|_| json!(text))
            .map_err(|_| "Enter a time as 2026-03-01T12:00:00Z"),
        "integer" => text
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| "Enter a whole number"),
        "number" => text
            .parse::<Number>()
            .map(Value::Number)
            .map_err(|_| "Enter a number, with a point for the decimals (12.5)"),
        // No schema a node serves has one of these today.
        _ => serde_json::from_str(text).map_err(|_| "Enter the value as JSON"),
    }
    .map(Some)
}

/// One line that says what a value holds.
fn summary(value: &Value) -> String {
    let text = match value {
        Value::Null => String::new(),
        Value::String(text) => plain(text),
        Value::Bool(yes) => if *yes { "yes" } else { "no" }.to_owned(),
        Value::Array(entries) => format!(
            "{}: {}",
            entries.len(),
            entries.iter().map(summary).collect::<Vec<_>>().join("; ")
        ),
        Value::Object(members) => members.values().map(summary).collect::<Vec<_>>().join(", "),
        number => number.to_string(),
    };
    shorten(&text, 44)
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let head: String = text.chars().take(max - 1).collect();
    format!("{head}…")
}

/// A member that can hold personal data, by the name a statement about it goes under
/// (nested ones joined with a point), and every value that stands there.
pub type Marked = (String, Vec<Value>);

/// The members with a value that `schema` marks as able to hold personal data.
pub fn may_hold_personal_data(schema: &Value, value: &Value) -> Vec<Marked> {
    fn walk(schema: Schema<'_>, value: &Value, path: &str, found: &mut Vec<Marked>) {
        if let Value::Array(entries) = value {
            let entry = schema.at(&schema.here["items"]);
            entries.iter().for_each(|e| walk(entry, e, path, found));
            return;
        }
        for (name, member) in schema.members() {
            let Some(inner) = value.get(name).filter(|v| !v.is_null()) else {
                continue;
            };
            let path = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}.{name}")
            };
            if member.here["x-personal-data"] == json!(true) {
                match found.iter_mut().find(|(name, _)| *name == path) {
                    Some((_, values)) => values.push(inner.clone()),
                    None => found.push((path.clone(), vec![inner.clone()])),
                }
            }
            walk(member, inner, &path, found);
        }
    }
    let mut found = Vec::new();
    let root = Schema {
        root: schema,
        here: schema,
    };
    walk(root, value, "", &mut found);
    found
}

/// Every member `schema` marks as able to hold personal data, with a value or not.
pub fn personal_data_fields(schema: &Value) -> Vec<String> {
    fn walk(schema: Schema<'_>, path: &str, found: &mut Vec<String>) {
        if schema.here["items"].is_object() {
            walk(schema.at(&schema.here["items"]), path, found);
        }
        for (name, member) in schema.members() {
            let path = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}.{name}")
            };
            if member.here["x-personal-data"] == json!(true) {
                found.push(path.clone());
            }
            walk(member, &path, found);
        }
    }
    let mut found = Vec::new();
    let root = Schema {
        root: schema,
        here: schema,
    };
    walk(root, "", &mut found);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema() -> Value {
        json!({
            "definitions": { "entry": {
                "type": "object", "required": ["name"],
                "properties": {
                    "name": { "type": "string" },
                    "note": { "type": "string", "x-personal-data": true }
                }
            }},
            "type": "object",
            "required": ["voltage", "maker"],
            "properties": {
                "voltage": { "type": "number", "description": "In volts. Not in millivolts." },
                "cycles": { "type": ["integer", "null"] },
                "maker": { "$ref": "#/definitions/entry" },
                "history": { "type": "array", "items": { "$ref": "#/definitions/entry" } }
            }
        })
    }

    #[test]
    fn what_is_missing_is_named_by_its_path() {
        let schema = schema();
        let root = Schema {
            root: &schema,
            here: &schema,
        };
        let value = json!({ "maker": { "note": "x" }, "voltage": null });
        let missing = missing(root, value.as_object().unwrap());
        assert_eq!(missing, ["maker.name", "voltage"]);
    }

    #[test]
    fn a_text_becomes_what_the_schema_asks_for() {
        assert_eq!(parse("number", "12.5"), Ok(Some(json!(12.5))));
        assert_eq!(parse("integer", "400"), Ok(Some(json!(400))));
        assert_eq!(parse("string", "400"), Ok(Some(json!("400"))));
        assert_eq!(parse("number", ""), Ok(None));
        assert_eq!(parse("date", "2026-03-01"), Ok(Some(json!("2026-03-01"))));
        assert!(parse("date", "1 March 2026").is_err());
        assert!(parse("date-time", "2026-03-01").is_err());
        assert!(parse("number", "12,5").is_err());
        assert!(parse("integer", "12.5").is_err());
    }

    #[test]
    fn personal_data_is_found_where_the_schema_marks_it() {
        let schema = schema();
        assert_eq!(
            personal_data_fields(&schema),
            ["history.note", "maker.note"]
        );
        let value = json!({
            "history": [{ "name": "a" }, { "note": "b" }, { "note": "d" }],
            "maker": { "name": "c" }
        });
        assert_eq!(
            may_hold_personal_data(&schema, &value),
            [("history.note".to_owned(), vec![json!("b"), json!("d")])]
        );
    }

    #[test]
    fn help_is_the_first_sentence_and_a_type_ignores_null() {
        let schema = schema();
        let root = Schema {
            root: &schema,
            here: &schema,
        };
        assert_eq!(root.at(&schema["properties"]["voltage"]).help(), "In volts");
        assert_eq!(root.at(&schema["properties"]["cycles"]).kind(), "integer");
    }
}
