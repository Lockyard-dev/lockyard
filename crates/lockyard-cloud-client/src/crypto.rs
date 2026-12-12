//! Client-side content encryption. Coordination fields deliberately stay clear.
use ring::{
    aead, digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
const LABEL: &[u8] = b"lockyard-cloud-key-id-v1";
const WORDS: &str = include_str!("english.txt");
const PREFIX: &str = "lyenc1.";

const SESSION_META: &str = "$lockyard_session_v1";
const MAIL_CONTENT: &str = "$lockyard_mail_v1:";
const MAIL_SENDER: &str = "lyml1.";
pub(crate) const TASK_SEARCH_UNREADABLE: &str = "_lockyard_task_search_unreadable";
// 12 nonce bytes and 16 tag bytes, encoded with unpadded base64url.
const MIN_ENVELOPE_PAYLOAD_LEN: usize = 38;

pub(crate) fn task_search_unreadable() -> crate::ClientError {
    crate::protocol::local(
        "task_search_content_unavailable",
        "task search cannot read encrypted task fields; verify the local workspace key with `lockyard cloud key`",
    )
}

fn task_search_envelope_payload(text: &str) -> Option<&str> {
    // Match the wire shape accepted by the server. WorkspaceKey::decrypt still
    // authenticates the envelope and requires the exact local key ID.
    let (id, payload) = text.strip_prefix(PREFIX)?.split_once('.')?;
    let is_base64url = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    (id.len() <= 64 && is_base64url(id) && payload.len() % 4 != 1 && is_base64url(payload))
        .then_some(payload)
}

pub(crate) fn task_search_has_short_envelope(response: &Value) -> bool {
    let items = response["items"]
        .as_array()
        .map_or_else(|| std::slice::from_ref(response), Vec::as_slice);
    items.iter().any(|item| {
        ["title", "body", "acceptance"]
            .into_iter()
            .map(|field| &item[field])
            .chain(
                item["evidence"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|entry| &entry["value"]),
            )
            .filter_map(Value::as_str)
            .filter_map(task_search_envelope_payload)
            .any(|payload| payload.len() < MIN_ENVELOPE_PAYLOAD_LEN)
    })
}

pub(crate) fn open_task_search_content(
    response: &mut Value,
    workspace: Option<&str>,
    key: Option<&WorkspaceKey>,
    encryption_required: bool,
    forced_encryption: bool,
) -> Result<(), crate::ClientError> {
    let open = |field: &mut Value,
                name: &str,
                alternate: Option<&str>|
     -> Result<(), crate::ClientError> {
        let Some(text) = field.as_str().filter(|text| !text.is_empty()) else {
            return Ok(());
        };
        // Required cloud mode can contain pre-encryption plaintext and envelopes
        // whose payload passed the server's shape check but cannot be opened.
        let envelope = task_search_envelope_payload(text).is_some_and(|payload| {
            encryption_required || payload.len() >= MIN_ENVELOPE_PAYLOAD_LEN
        });
        if envelope {
            let plain = key
                .zip(workspace)
                .ok_or_else(task_search_unreadable)
                .and_then(|(key, workspace)| {
                    decrypt_compatible(key, workspace, name, alternate, text)
                        .map_err(|_| task_search_unreadable())
                })?;
            *field = Value::String(plain);
        } else if forced_encryption {
            return Err(task_search_unreadable());
        }
        Ok(())
    };
    let open_item = |item: &mut Value| -> Result<(), crate::ClientError> {
        for name in ["title", "body", "acceptance"] {
            if let Some(field) = item.get_mut(name) {
                open(field, name, None)?;
            }
        }
        if let Some(evidence) = item.get_mut("evidence").and_then(Value::as_array_mut) {
            for entry in evidence {
                let owner_decision = entry["kind"] == "decision"
                    && matches!(
                        entry["source"].as_str(),
                        Some("direct_owner" | "relayed_owner")
                    );
                if let Some(value) = entry.get_mut("value") {
                    if owner_decision {
                        open(value, "owner_word", Some("value"))?;
                    } else {
                        open(value, "value", None)?;
                    }
                }
            }
        }
        Ok(())
    };
    if let Some(items) = response.get_mut("items").and_then(Value::as_array_mut) {
        for item in items {
            let unreadable = open_item(item).is_err();
            if let Some(item) = item.as_object_mut() {
                item.remove(TASK_SEARCH_UNREADABLE);
                if unreadable {
                    item.insert(TASK_SEARCH_UNREADABLE.into(), Value::Bool(true));
                }
            }
        }
        Ok(())
    } else {
        open_item(response)
    }
}
const MAIL_SENDER_WIRE_LIMIT: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailContent {
    body: String,
    from_client: String,
}
const FIELDS: &str = include_str!("../content-fields.json");
const OPENAPI: &str = include_str!("../tests/fixtures/openapi.json");
#[derive(Debug, Clone)]
struct Field {
    schema: String,
    property: String,
    name: String,
    when: BTreeMap<String, Vec<String>>,
}
#[derive(Debug)]
struct FieldMap {
    fields: Vec<Field>,
}
impl<'de> Deserialize<'de> for FieldMap {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Entry {
            schema: String,
            property: String,
            name: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Selector {
            schema: String,
            property: String,
            name: String,
            #[serde(deserialize_with = "deserialize_conditions")]
            when: BTreeMap<String, Vec<String>>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Manifest {
            version: Option<u8>,
            protocol_min: Option<u8>,
            fields: Vec<Entry>,
            #[serde(default)]
            clear: Vec<Value>,
            #[serde(default)]
            selectors: Vec<Selector>,
        }
        let manifest = Manifest::deserialize(deserializer)?;
        let versioned = manifest.version.is_some() || manifest.protocol_min.is_some();
        if (versioned || !manifest.selectors.is_empty())
            && (manifest.version != Some(2) || manifest.protocol_min != Some(2))
        {
            return Err(serde::de::Error::custom(
                "unsupported content selector manifest version",
            ));
        }
        let mut seen = HashSet::new();
        let mut fields = Vec::new();
        for selector in manifest.selectors {
            // Version 2 admits only the two owner-close contexts defined by EP-12.
            // A future selector must be introduced deliberately with its protocol contract.
            let approved = selector.name == "owner_word"
                && match (selector.schema.as_str(), selector.property.as_str()) {
                    ("RegistryEvidenceDto", "value") => {
                        selector.when.len() == 2
                            && selector
                                .when
                                .get("kind")
                                .is_some_and(|values| values == &["decision"])
                            && selector.when.get("source").is_some_and(|values| {
                                values.iter().all(|value| {
                                    matches!(value.as_str(), "direct_owner" | "relayed_owner")
                                })
                            })
                    }
                    ("RegistryEventDto", "reason") => {
                        selector.when.len() == 1
                            && selector
                                .when
                                .get("op")
                                .is_some_and(|values| values == &["owner_closed"])
                    }
                    _ => false,
                };
            if selector.schema.is_empty()
                || selector.property.is_empty()
                || selector.name.is_empty()
                || selector.when.is_empty()
                || selector.when.iter().any(|(property, values)| {
                    property.is_empty()
                        || values.is_empty()
                        || values.iter().any(String::is_empty)
                        || values.iter().collect::<HashSet<_>>().len() != values.len()
                })
                || !seen.insert((selector.schema.clone(), selector.property.clone()))
                || !approved
            {
                return Err(serde::de::Error::custom(
                    "invalid or ambiguous content selector",
                ));
            }
            fields.push(Field {
                schema: selector.schema,
                property: selector.property,
                name: selector.name,
                when: selector.when,
            });
        }
        let _ = manifest.clear;
        fields.extend(manifest.fields.into_iter().map(|entry| Field {
            schema: entry.schema,
            property: entry.property,
            name: entry.name,
            when: BTreeMap::new(),
        }));
        Ok(Self { fields })
    }
}
fn deserialize_conditions<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, Vec<String>>, D::Error> {
    struct Conditions;
    impl<'de> serde::de::Visitor<'de> for Conditions {
        type Value = BTreeMap<String, Vec<String>>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("unique context properties with string-array choices")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            let mut conditions = BTreeMap::new();
            while let Some((property, values)) = map.next_entry::<String, Vec<String>>()? {
                if conditions.insert(property, values).is_some() {
                    return Err(serde::de::Error::custom(
                        "duplicate content selector context property",
                    ));
                }
            }
            Ok(conditions)
        }
    }
    deserializer.deserialize_map(Conditions)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldRule {
    pub method: &'static str,
    pub route: &'static str,
    pub pointer: &'static str,
    pub name: &'static str,
}
// Compatibility metadata; transformations below are driven by OpenAPI schemas and content-fields.json.
pub const CONTENT_FIELDS: &[FieldRule] = &[];
pub fn route_matches(pattern: &str, route: &str) -> bool {
    let a = pattern.split('/').collect::<Vec<_>>();
    let b = route
        .split('?')
        .next()
        .unwrap_or(route)
        .split('/')
        .collect::<Vec<_>>();
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| *x == "*" || *x == y)
}
/// The table and the document are embedded, so they are parsed once and shared.
fn parsed() -> Result<&'static (FieldMap, Value), String> {
    static PARSED: std::sync::OnceLock<Result<(FieldMap, Value), String>> =
        std::sync::OnceLock::new();
    PARSED
        .get_or_init(|| {
            let map: FieldMap = serde_json::from_str(FIELDS).map_err(|e| e.to_string())?;
            let mut api: Value = serde_json::from_str(OPENAPI).map_err(|e| e.to_string())?;
            // LC-0019/0020 additive response contract. Keep the published fixture intact;
            // classify each new field on its specific DTO, including nested claim content.
            let schemas = &mut api["components"]["schemas"];
            for schema in ["CoordinationClaim", "CoordinationClaimReceipt"] {
                schemas[schema]["properties"]["held"] = serde_json::json!({"type":["boolean","null"]});
                schemas[schema]["properties"]["idle_release_at"] = serde_json::json!({"type":["string","integer","null"]});
            }
            schemas["CoordinationCheckResult"]["properties"]["mode"] = serde_json::json!({"type":["string","null"],"enum":["shared","exclusive",null]});
            schemas["CoordinationCheckResult"]["properties"]["auto_grantable"] = serde_json::json!({"type":["boolean","null"]});
            schemas["CoordinationRequest"]["properties"]["granted"] = serde_json::json!({"type":["boolean","null"]});
            schemas["CoordinationRequest"]["properties"]["claim"] = serde_json::json!({"anyOf":[{"type":"null"},{"$ref":"#/components/schemas/CoordinationClaimReceipt"}]});
            for schema in ["CoordinationMessage", "CoordinationMessageWrite"] {
                schemas[schema]["properties"]["urgent"] = serde_json::json!({"type":"boolean"});
            }
            // Older schemas omit the separate reply sender field accepted by the server.
            schemas["CoordinationReplyWrite"]["properties"]["from_client"] = serde_json::json!({"type":"string"});
            for field in ["address", "role", "from_alias"] {
                schemas["CoordinationMessage"]["properties"][field] = serde_json::json!({"type":["string","null"]});
            }
            schemas["CoordinationMessage"]["properties"]["recipients"] = serde_json::json!({"type":["array","null"],"items":{"type":"string"}});
            schemas["CoordinationMessage"]["properties"]["reply_to"] = serde_json::json!({"type":["integer","null"]});
            // mail_push_v1 uses `from` as an alias of the sender session metadata.
            schemas["CoordinationMessage"]["properties"]["from"] = serde_json::json!({"type":"string"});
            schemas["CoordinationMessage"]["properties"]["replied_at"] = serde_json::json!({"type":["string","integer","null"]});
            // Legacy sent receipts used integer epoch milliseconds.
            let sent = &mut schemas["CoordinationSentReceipt"]["properties"];
            sent["created_at"]["type"] = serde_json::json!(["string", "integer"]);
            for field in ["delivered_at", "read_at", "replied_at"] {
                sent[field]["type"] = serde_json::json!(["null", "string", "integer"]);
            }
            for field in map.fields.iter().filter(|field| !field.when.is_empty()) {
                let properties = api["components"]["schemas"][&field.schema]["properties"]
                    .as_object()
                    .ok_or("content selector schema is unavailable")?;
                if !properties.contains_key(&field.property)
                    || field
                        .when
                        .keys()
                        .any(|property| !properties.contains_key(property))
                {
                    return Err("content selector property is unavailable".into());
                }
            }
            Ok((map, api))
        })
        .as_ref()
        .map_err(Clone::clone)
}

pub fn transform_fields(
    value: &mut Value,
    method: &str,
    route: &str,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    encrypt: bool,
) -> Result<(), String> {
    transform_fields_policy(value, method, route, workspace, key, encrypt, false)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn transform_fields_policy(
    value: &mut Value,
    method: &str,
    route: &str,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    encrypt: bool,
    require_encrypted: bool,
) -> Result<(), String> {
    transform_fields_policy_context(
        value,
        method,
        route,
        workspace,
        key,
        encrypt,
        require_encrypted,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn transform_fields_policy_context(
    value: &mut Value,
    method: &str,
    route: &str,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    encrypt: bool,
    require_encrypted: bool,
    identity_context: Option<&Value>,
) -> Result<(), String> {
    if route.split('?').next() == Some("/api/v1/zones/catalog")
        && (require_encrypted || value.get("format").is_some() || value.get("catalog").is_some())
    {
        // The typed catalog is signed over its wire ciphertext. Never run the generic
        // field transformer over content or metadata after the MAC has been computed.
        use lockyard_core::catalog::{CoordinationZoneCatalog, CoordinationZoneCatalogWrite};
        let wire = if value.get("catalog").is_some() {
            let write: CoordinationZoneCatalogWrite =
                serde_json::from_value(value.clone()).map_err(|_| "catalog_invalid".to_string())?;
            write.validate().map_err(|error| error.to_string())?;
            write.catalog
        } else {
            CoordinationZoneCatalog::from_json(&value.to_string())
                .map_err(|error| error.to_string())?
        };
        crate::catalog::verify_catalog(
            key.ok_or("catalog_key_unavailable")?,
            workspace,
            &wire.repository,
            &wire,
            None,
        )
        .map_err(|error| error.to_string())?;
        return Ok(());
    }
    // Acquisition receipts are operation metadata, absent from the legacy shared
    // claim schema. Admit only this boolean on the exact POST reply, then run the
    // complete existing claim/content validation without changing that schema.
    if require_encrypted
        && !encrypt
        && method.eq_ignore_ascii_case("POST")
        && route.split('?').next() == Some("/api/v1/zones/claims")
        && let Some(created) = value.get("created").cloned()
    {
        if !created.is_boolean() {
            return Err("required node claim creation receipt must be boolean".into());
        }
        let mut claim = value.clone();
        claim
            .as_object_mut()
            .expect("field belongs to object")
            .remove("created");
        transform_fields_policy(&mut claim, method, route, workspace, key, false, true)?;
        claim["created"] = created;
        *value = claim;
        return Ok(());
    }
    let (map, api) = parsed()?;
    let normalized = route.split('?').next().unwrap_or(route);
    let mut schemas = Vec::new();
    let mut inline_schemas = Vec::new();
    let mut matched = false;
    for (path, ops) in api["paths"].as_object().ok_or("bad OpenAPI paths")? {
        if !openapi_path_matches(path, normalized) {
            continue;
        }
        let Some(op) = ops.get(method.to_ascii_lowercase()) else {
            continue;
        };
        matched = true;
        if encrypt {
            let node = op
                .get("requestBody")
                .and_then(|x| x.get("content"))
                .and_then(|x| x.get("application/json"))
                .and_then(|x| x.get("schema"));
            if let Some(n) = node {
                if n.get("properties").is_some() {
                    inline_schemas.push(n);
                } else {
                    collect_refs(n, &mut schemas)
                }
            }
        } else {
            let node = op
                .get("responses")
                .and_then(Value::as_object)
                .and_then(|r| {
                    r.iter()
                        .find(|(code, _)| code.starts_with('2'))
                        .map(|(_, v)| v)
                })
                .and_then(|x| x.get("content"))
                .and_then(|x| x.get("application/json"))
                .and_then(|x| x.get("schema"));
            if let Some(n) = node {
                collect_refs(n, &mut schemas)
            }
        }
    }
    if !encrypt
        && method == "DELETE"
        && openapi_path_matches("/api/v1/zones/claims/{id}", normalized)
    {
        // The server now models the two release replies as an anyOf.
        schemas.clear();
        if value.get("deleted") == Some(&Value::Bool(true)) {
            schemas.push("CoordinationClaimReleaseResult".into());
        } else if value.get("paths").is_some() {
            schemas.push("CoordinationClaim".into());
        }
    }
    if require_encrypted && !matched {
        return Err("required node encryption does not support this API operation".into());
    }
    if require_encrypted
        && !encrypt
        && schemas.is_empty()
        && !value.is_null()
        && value != &serde_json::json!({})
        && value != &serde_json::json!([])
    {
        return Err("required node response has no classified schema".into());
    }
    if require_encrypted && encrypt {
        if schemas.is_empty()
            && inline_schemas.is_empty()
            && !value.is_null()
            && value != &serde_json::json!({})
        {
            return Err("required node encryption does not support this request body".into());
        }
        for schema in &schemas {
            validate_request_shape(
                value,
                &api["components"]["schemas"][schema],
                &api["components"]["schemas"],
                Some(schema),
            )?;
        }
        for definition in inline_schemas {
            validate_inline_metadata_request(value, definition, &api["components"]["schemas"])?;
        }
    }
    if encrypt
        && matches!(normalized, "/api/v1/zones/claims" | "/api/v1/zones/queue")
        && let Some(meta) = value.get("meta").and_then(Value::as_object)
    {
        let identity: serde_json::Map<String, Value> = meta
            .iter()
            .filter(|(name, _)| matches!(name.as_str(), "session_label" | "parent_pid" | "pid"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !identity.is_empty() && !safe_start_work_meta(&Value::Object(identity)) {
            return Err("encrypted session identity requires session_label of 1..64 ASCII label characters and numeric pid/parent_pid".into());
        }
    }
    // Session changes on handover. Bind identity to the immutable acquisition nonce,
    // and to the claim id only when the caller already knows it.
    if encrypt
        && matches!(normalized, "/api/v1/zones/claims" | "/api/v1/zones/queue")
        && let Some(meta) = value.get_mut("meta").and_then(Value::as_object_mut)
        && meta
            .keys()
            .any(|name| matches!(name.as_str(), "session_label" | "parent_pid" | "pid"))
    {
        meta.entry("lockyard_start_work_nonce")
            .or_insert_with(|| Value::String(crate::ulid()));
    }
    let session_context =
        if encrypt && matches!(normalized, "/api/v1/zones/claims" | "/api/v1/zones/queue") {
            let mut context = identity_context.cloned().unwrap_or_else(|| value.clone());
            if let Some(object) = context.as_object_mut() {
                object.insert(
                    "meta".into(),
                    value.get("meta").cloned().unwrap_or(Value::Null),
                );
            }
            stable_session_meta_context_object(
                context.as_object().ok_or("invalid identity context")?,
                true,
            )
        } else {
            String::new()
        };
    // Keep identity in meta so editing a claim's note cannot erase the chat label.
    // Only the acquisition nonce stays clear; peers authenticate the encrypted envelope.
    if encrypt
        && matches!(normalized, "/api/v1/zones/claims" | "/api/v1/zones/queue")
        && let Some(meta) = value.get_mut("meta").and_then(Value::as_object_mut)
    {
        let mut identity = serde_json::Map::new();
        for name in ["session_label", "parent_pid", "pid"] {
            if let Some(field) = meta.remove(name) {
                identity.insert(name.into(), field);
            }
        }
        if !identity.is_empty() {
            let cipher = key.ok_or("session metadata key unavailable")?.encrypt(
                workspace,
                &session_context,
                &Value::Object(identity).to_string(),
            )?;
            meta.insert(SESSION_META.into(), Value::String(cipher));
        }
    }
    if encrypt
        && method == "POST"
        && (normalized == "/api/v1/bus/messages"
            || openapi_path_matches("/api/v1/bus/messages/{id}/reply", normalized))
        && let Some(sender) = value.get("from_client").filter(|sender| !sender.is_null())
    {
        let sender = sender.as_str().ok_or("mail sender label must be text")?;
        let body = value
            .get("body")
            .and_then(Value::as_str)
            .ok_or("mail body must be text")?;
        let key = key.ok_or("mail content key unavailable")?;
        let body = if body.starts_with(PREFIX) {
            key.decrypt(workspace, "body", body)?;
            body.to_owned()
        } else {
            key.encrypt(workspace, "body", body)?
        };
        let label = if let Some(payload) = sender.strip_prefix(MAIL_SENDER)
            && decrypt_mail_sender(key, workspace, &body, payload).is_ok()
        {
            sender.to_owned()
        } else {
            // Legacy readers decrypt body directly. Bind the separate label to its ciphertext.
            let label = key.encrypt(workspace, &mail_sender_context(&body), sender)?;
            // The body already identifies the workspace key. Omit its repeated ID so
            // a maximum-length CLI/MCP label fits the server's from_client limit.
            let (_, payload) = label.rsplit_once('.').expect("encrypted envelope");
            format!("{MAIL_SENDER}{payload}")
        };
        if label.len() > MAIL_SENDER_WIRE_LIMIT {
            return Err("encrypted mail sender label exceeds the server's 256-byte limit".into());
        }
        value["body"] = Value::String(body);
        value["from_client"] = Value::String(label);
    }
    let duplicate_nonces = duplicate_session_meta_nonces(value);
    let mut touched = Vec::new();
    for schema in schemas {
        visit(
            value,
            &schema,
            &api["components"]["schemas"],
            &map.fields,
            workspace,
            key,
            encrypt,
            require_encrypted,
            false,
            &mut touched,
        )?;
    }
    if !encrypt {
        restore_encrypted_session_meta(value, workspace, key, &duplicate_nonces)?;
    }
    Ok(())
}

fn mail_sender_context(body: &str) -> String {
    let digest = digest::digest(&digest::SHA256, body.as_bytes());
    format!("{MAIL_SENDER}{}", base64url(digest.as_ref()))
}

fn decrypt_mail_sender(
    key: &WorkspaceKey,
    workspace: &str,
    body: &str,
    payload: &str,
) -> Result<String, String> {
    let label = format!("{PREFIX}{}.{payload}", key.key_id());
    key.decrypt(workspace, &mail_sender_context(body), &label)
}

fn duplicate_session_meta_nonces(value: &Value) -> std::collections::HashSet<String> {
    // A server can copy an envelope with its nonce between claims. Neither copy
    // is an authenticated identity when the acquisition marker is ambiguous.
    fn collect(
        value: &Value,
        seen: &mut std::collections::HashSet<String>,
        duplicates: &mut std::collections::HashSet<String>,
    ) {
        match value {
            Value::Array(items) => {
                for item in items {
                    collect(item, seen, duplicates);
                }
            }
            Value::Object(object) => {
                if let Some(meta) = object.get("meta")
                    && let Some(nonce) = meta
                        .get("lockyard_start_work_nonce")
                        .and_then(Value::as_str)
                    && !seen.insert(nonce.to_string())
                {
                    duplicates.insert(nonce.to_string());
                }
                for (name, child) in object {
                    if name != "meta" {
                        collect(child, seen, duplicates);
                    }
                }
            }
            _ => {}
        }
    }
    let mut duplicates = std::collections::HashSet::new();
    collect(
        value,
        &mut std::collections::HashSet::new(),
        &mut duplicates,
    );
    duplicates
}

fn restore_encrypted_session_meta(
    value: &mut Value,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    duplicates: &std::collections::HashSet<String>,
) -> Result<(), String> {
    match value {
        Value::Array(items) => {
            for item in items {
                restore_encrypted_session_meta(item, workspace, key, duplicates)?;
            }
        }
        Value::Object(object) => {
            let contexts = [
                stable_session_meta_context_object(object, true),
                stable_session_meta_context_object(object, false),
                session_meta_context_object(object, true),
                session_meta_context_object(object, false),
            ];
            if let Some(meta) = object.get_mut("meta").and_then(Value::as_object_mut)
                && let Some(cipher) = meta.remove(SESSION_META)
            {
                let identity = (|| -> Result<Value, String> {
                    if meta
                        .get("lockyard_start_work_nonce")
                        .and_then(Value::as_str)
                        .is_some_and(|nonce| duplicates.contains(nonce))
                    {
                        return Err("ambiguous session identity nonce".into());
                    }
                    let cipher = cipher
                        .as_str()
                        .filter(|cipher| cipher.starts_with(PREFIX) && cipher.len() <= 2048)
                        .ok_or("invalid encrypted session metadata")?;
                    let key = key.ok_or("session metadata key unavailable")?;
                    let text = contexts
                        .iter()
                        .find_map(|context| key.decrypt(workspace, context, cipher).ok())
                        .ok_or("session identity authentication failed")?;
                    let identity: Value = serde_json::from_str(&text)
                        .map_err(|_| "invalid encrypted session identity")?;
                    if !safe_start_work_meta(&identity)
                        || !identity.as_object().is_some_and(|identity| {
                            identity.keys().all(|name| {
                                matches!(name.as_str(), "session_label" | "parent_pid" | "pid")
                            })
                        })
                    {
                        return Err("unclassified encrypted session identity".into());
                    }
                    Ok(identity)
                })();
                // Identity is display-only. A damaged or old handover envelope must
                // never prevent lock authority, status or another claim from being read.
                for name in ["session_label", "pid", "parent_pid"] {
                    meta.remove(name);
                }
                match identity {
                    Ok(Value::Object(identity)) => {
                        meta.extend(identity);
                    }
                    _ => {
                        meta.insert("identity_unavailable".into(), Value::Bool(true));
                    }
                }
            }
            for (name, child) in object {
                if name != "meta" {
                    restore_encrypted_session_meta(child, workspace, key, duplicates)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Wire metadata admits only a bounded ciphertext and the existing acquisition nonce.
fn safe_encrypted_session_meta(value: &Value) -> bool {
    value.as_object().is_some_and(|object| {
        object.contains_key(SESSION_META)
            && object.iter().all(|(name, value)| {
                if name == SESSION_META {
                    value
                        .as_str()
                        .is_some_and(|cipher| cipher.starts_with(PREFIX) && cipher.len() <= 2048)
                } else {
                    name == "lockyard_start_work_nonce"
                        && safe_start_work_meta(&serde_json::json!({name: value}))
                }
            })
    })
}

fn stable_session_meta_context_object(
    value: &serde_json::Map<String, Value>,
    with_claim: bool,
) -> String {
    let nonce = value
        .get("meta")
        .and_then(|meta| meta.get("lockyard_start_work_nonce"))
        .cloned()
        .unwrap_or(Value::Null);
    let claim = if with_claim {
        value
            .get("id")
            .or_else(|| value.get("claim_id"))
            .cloned()
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    format!("session_meta_v2:{}", serde_json::json!([nonce, claim]))
}

// Round-4 envelopes used the mutable session, retained only as a read fallback.
#[cfg(test)]
fn session_meta_context(value: &Value, with_claim: bool) -> String {
    value.as_object().map_or_else(
        || "session_meta:[\"\",null]".into(),
        |object| session_meta_context_object(object, with_claim),
    )
}

fn session_meta_context_object(value: &serde_json::Map<String, Value>, with_claim: bool) -> String {
    let session = value
        .get("session")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let claim = with_claim
        .then(|| value.get("id").or_else(|| value.get("claim_id")))
        .flatten()
        .cloned()
        .unwrap_or(Value::Null);
    format!("session_meta:{}", serde_json::json!([session, claim]))
}

fn validate_inline_metadata_request(
    value: &Value,
    definition: &Value,
    schemas: &Value,
) -> Result<(), String> {
    if value.is_null() {
        return if definition["type"] == "null"
            || definition["type"]
                .as_array()
                .is_some_and(|types| types.iter().any(|kind| kind == "null"))
        {
            Ok(())
        } else {
            Err("required node inline metadata cannot be null".into())
        };
    }
    validate_request_shape(value, definition, schemas, None)?;
    if definition["format"] == "uuid"
        && !value.as_str().is_some_and(|text| {
            text.len() == 36
                && text.bytes().enumerate().all(|(index, byte)| {
                    if matches!(index, 8 | 13 | 18 | 23) {
                        byte == b'-'
                    } else {
                        byte.is_ascii_hexdigit()
                    }
                })
        })
    {
        return Err("required node inline metadata must be a UUID".into());
    }
    if let Some(properties) = definition.get("properties").and_then(Value::as_object) {
        if definition.get("additionalProperties") != Some(&Value::Bool(false)) {
            return Err("required node inline request schema must be closed".into());
        }
        if definition
            .get("required")
            .and_then(Value::as_array)
            .is_some_and(|required| {
                required
                    .iter()
                    .any(|name| name.as_str().is_none_or(|name| value.get(name).is_none()))
            })
        {
            return Err("required node request is missing a required field".into());
        }
        for (name, child) in properties {
            if let Some(value) = value.get(name) {
                // Inline metadata has no schema identity for a content-field manifest entry.
                if matches!(
                    name.as_str(),
                    "body"
                        | "text"
                        | "reply"
                        | "brief"
                        | "report"
                        | "reason"
                        | "accept"
                        | "acceptance"
                        | "title"
                        | "value"
                        | "resolution"
                        | "purpose"
                        | "comment"
                        | "owner_word"
                        | "content"
                ) {
                    return Err("required node inline request contains unclassified content".into());
                }
                validate_inline_metadata_request(value, child, schemas)?;
            }
        }
    }
    if let Some(number) = value.as_f64()
        && (definition
            .get("minimum")
            .and_then(Value::as_f64)
            .is_some_and(|min| number < min)
            || definition
                .get("maximum")
                .and_then(Value::as_f64)
                .is_some_and(|max| number > max))
    {
        return Err("required node inline metadata is outside its declared range".into());
    }
    Ok(())
}
fn openapi_path_matches(template: &str, path: &str) -> bool {
    let a = template.split('/').collect::<Vec<_>>();
    let b = path.split('/').collect::<Vec<_>>();
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.starts_with('{') && x.ends_with('}') || *x == y)
}
#[allow(clippy::collapsible_if)]
fn collect_refs(v: &Value, out: &mut Vec<String>) {
    if let Some(r) = v.get("$ref").and_then(Value::as_str) {
        if let Some(s) = r.strip_prefix("#/components/schemas/") {
            out.push(s.into())
        }
    }
    if let Some(i) = v.get("items") {
        collect_refs(i, out)
    }
    if let Some(a) = v.get("allOf").and_then(Value::as_array) {
        for x in a {
            collect_refs(x, out)
        }
    }
}
fn selected_field<'a>(
    fields: &'a [Field],
    schema: &str,
    property: &str,
    value: &Value,
) -> Option<&'a str> {
    fields
        .iter()
        .find(|field| {
            field.schema == schema
                && field.property == property
                && field.when.iter().all(|(property, choices)| {
                    value
                        .get(property)
                        .and_then(Value::as_str)
                        .is_some_and(|actual| choices.iter().any(|choice| choice == actual))
                })
        })
        .map(|field| field.name.as_str())
}
#[allow(clippy::collapsible_if, clippy::too_many_arguments)]
fn visit(
    v: &mut Value,
    schema: &str,
    schemas: &Value,
    fields: &[Field],
    workspace: &str,
    key: Option<&WorkspaceKey>,
    enc: bool,
    require_encrypted: bool,
    event_payload: bool,
    touched: &mut Vec<String>,
) -> Result<(), String> {
    let Some(def) = schemas.get(schema) else {
        return if require_encrypted && !enc {
            Err("required node response schema is unavailable".into())
        } else {
            Ok(())
        };
    };
    // The additive claim receipt repeats the claim DTO and adds only creation metadata.
    // Keep one content classification/decoder for both response schemas.
    let schema = if schema == "CoordinationClaimReceipt" {
        "CoordinationClaim"
    } else {
        schema
    };
    if v.is_null() {
        return Ok(());
    }
    if let Some(values) = v.as_array_mut() {
        for value in values {
            visit(
                value,
                schema,
                schemas,
                fields,
                workspace,
                key,
                enc,
                require_encrypted,
                event_payload,
                touched,
            )?;
        }
        return Ok(());
    }
    if require_encrypted && !enc && !def.get("properties").is_some_and(Value::is_object) {
        return Err("required node response has an unclassified JSON schema".into());
    }
    if require_encrypted && !enc && !v.is_object() {
        return Err("required node response must be a typed object".into());
    }
    if !enc && matches!(schema, "CoordinationEvent" | "RegistryEventDto") {
        visit_event(
            v,
            schema,
            schemas,
            fields,
            workspace,
            key,
            require_encrypted,
            touched,
        )?;
    }
    if !enc
        && schema == "CoordinationLostEvent"
        && let Some(reason) = v.get_mut("reason")
        && !matches!(
            reason.as_str(),
            Some("taken" | "idle" | "expired" | "unused_grant")
        )
    {
        decrypt_event_field(reason, "reason", workspace, key, require_encrypted)?;
    }
    let owner_decision = schema == "RegistryEvidenceDto"
        && v["kind"] == "decision"
        && matches!(v["source"].as_str(), Some("direct_owner" | "relayed_owner"));
    if !enc && schema == "CoordinationSentReceipt" && v["status"] == "failed" {
        v["body"] = Value::String(String::new());
    }
    let mail_body = if !enc && matches!(schema, "CoordinationMessage" | "CoordinationSentReceipt") {
        v["body"].as_str().filter(|body| body.starts_with(PREFIX))
    } else {
        None
    };
    let encrypted_mail = mail_body.is_some();
    let mail_sender = if schema == "CoordinationMessage"
        && let Some(body) = mail_body
    {
        v["from_client"]
            .as_str()
            .and_then(|label| label.strip_prefix(MAIL_SENDER))
            .map(|payload| {
                key.and_then(|key| decrypt_mail_sender(key, workspace, body, payload).ok())
                    .unwrap_or_else(|| "unknown".into())
            })
    } else {
        None
    };
    // Resolve every conditional against the original object, before decrypting a sibling.
    let content_names = def["properties"]
        .as_object()
        .map(|properties| {
            properties
                .keys()
                .filter_map(|property| {
                    selected_field(fields, schema, property, v)
                        .map(|name| (property.as_str(), name))
                })
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    if let (Some(obj), Some(props)) = (
        v.as_object_mut(),
        def.get("properties").and_then(Value::as_object),
    ) {
        if !enc && require_encrypted {
            for (property, value) in obj.iter() {
                if !props.contains_key(property)
                    && !(event_payload && event_payload_alias(schema, property, value))
                {
                    return Err("required node response contains an unsupported field".into());
                }
            }
        }
        for (p, sch) in props {
            if let Some(slot) = obj.get_mut(p) {
                if !enc && schema == "RegistryEventDto" && p == "reason" {
                    continue; // visit_event has already authenticated this contextual field.
                }
                if !enc
                    && require_encrypted
                    && schema == "CoordinationClaim"
                    && p == "foreign_dirty_paths"
                    && !slot.is_null()
                {
                    let entries = slot
                        .as_array_mut()
                        .ok_or("required node foreign dirty paths must be an array")?;
                    for entry in entries {
                        visit(
                            entry,
                            "CoordinationDirtyPathReply",
                            schemas,
                            fields,
                            workspace,
                            key,
                            false,
                            true,
                            event_payload,
                            touched,
                        )?;
                    }
                    continue;
                }
                if !enc
                    && require_encrypted
                    && matches!(
                        (schema, p.as_str()),
                        ("CoordinationDeliveryResult", "claimed")
                            | ("CoordinationSeenResult", "seen")
                    )
                    && !slot.is_null()
                {
                    if !slot
                        .as_array()
                        .is_some_and(|entries| entries.iter().all(safe_response_id))
                    {
                        return Err(
                            "required node response identifier list has an invalid type".into()
                        );
                    }
                    continue;
                }
                if !enc
                    && schema == "CoordinationClaim"
                    && p == "meta"
                    && slot.get(SESSION_META).is_some()
                    && !safe_encrypted_session_meta(slot)
                {
                    // Consume malformed display envelopes without exposing arbitrary JSON
                    // or preventing other claims from being read.
                    *slot = serde_json::json!({"identity_unavailable":true});
                    continue;
                }
                if !enc
                    && require_encrypted
                    && !slot.is_null()
                    && (p == "hold_until_ref"
                        || (p == "meta"
                            && !((matches!(
                                schema,
                                "CoordinationPresence" | "CoordinationPresenceActivity"
                            ) && safe_activity_meta(slot))
                                || (schema == "CoordinationClaim"
                                    && ((safe_start_work_meta(slot)
                                        && slot.as_object().is_some_and(|meta| {
                                            meta.keys()
                                                .all(|name| name == "lockyard_start_work_nonce")
                                        }))
                                        || safe_encrypted_session_meta(slot))))))
                {
                    return Err("required node response contains unclassified metadata".into());
                }
                if !enc
                    && ((schema == "CoordinationCheckResult" && p == "holder")
                        || (schema == "CoordinationClaim" && p == "conflicts"))
                {
                    if p == "holder" {
                        transform_conflict_entry(slot, workspace, key, require_encrypted)?;
                    } else {
                        transform_conflict_array(slot, workspace, key, require_encrypted)?;
                    }
                    continue;
                }
                let content_name = content_names.get(p.as_str()).copied().or_else(|| {
                    require_encrypted
                        .then(|| additional_node_content(schema, p))
                        .flatten()
                });
                let canonical_owner = content_name == Some("owner_word")
                    && ((owner_decision && p == "value")
                        || (schema == "RegistryOwnerCloseRequest" && p == "owner_word"));
                if let Some(content_name) = content_name {
                    let alternate = canonical_owner.then_some("value");
                    if let Some(s) = slot.as_str() {
                        if enc && s.starts_with(PREFIX) && (require_encrypted || canonical_owner) {
                            let key = key.ok_or("required node encryption key is unavailable")?;
                            let plain =
                                decrypt_compatible(key, workspace, content_name, alternate, s)?;
                            if canonical_owner && key.decrypt(workspace, "owner_word", s).is_err() {
                                *slot =
                                    Value::String(key.encrypt(workspace, "owner_word", &plain)?);
                            }
                        } else if enc && !s.starts_with(PREFIX) {
                            let k = key.ok_or_else(|| {
                                format!("workspace encryption is required but no local key is available; import the key with `lockyard cloud key import` before writing content ({schema}.{p})")
                            })?;
                            *slot = Value::String(k.encrypt(workspace, content_name, s)?);
                            touched.push(format!("{schema}.{p}"));
                        } else if !enc && require_encrypted {
                            if !s.is_empty() {
                                if !s.starts_with(PREFIX) {
                                    return Err(
                                        "required node content response contains plaintext".into(),
                                    );
                                }
                                let key = key.ok_or("required node response key is unavailable")?;
                                *slot = Value::String(
                                    decrypt_compatible(key, workspace, content_name, alternate, s).map_err(
                                        |_| "required node content response failed authentication",
                                    )?,
                                );
                            }
                        } else if !enc && s.starts_with(PREFIX) && canonical_owner {
                            *slot = Value::String(decrypt_compatible(
                                key.ok_or("content_authentication_failed")?,
                                workspace,
                                content_name,
                                alternate,
                                s,
                            )?);
                        } else if !enc && s.starts_with(PREFIX) {
                            *slot = Value::String(match key {
                                None if event_payload => {
                                    return Err("event content key is unavailable".into());
                                }
                                None => "[locked]".into(),
                                Some(k) if event_payload => {
                                    decrypt_compatible(k, workspace, content_name, alternate, s)?
                                }
                                Some(k) => {
                                    decrypt_compatible(k, workspace, content_name, alternate, s)
                                        .unwrap_or_else(|_| "[cannot decrypt]".into())
                                }
                            });
                        }
                    } else if require_encrypted && !slot.is_null() {
                        return Err("required node content must be text; structured content must be serialized locally".into());
                    }
                    continue;
                }
                if !enc
                    && require_encrypted
                    && (p == "meta"
                        || (p == "payload"
                            && matches!(schema, "CoordinationEvent" | "RegistryEventDto")))
                {
                    continue; // These slots were explicitly classified above or by visit_event.
                }
                if !enc
                    && require_encrypted
                    && !slot.is_null()
                    && matches!(
                        p.as_str(),
                        "id" | "claim_id"
                            | "thread_id"
                            | "in_reply_to"
                            | "task_id"
                            | "granted_from"
                            | "priority_of"
                            | "add_path_claim_id"
                            | "version"
                    )
                    && schema_uses_opaque_json(sch)
                {
                    if !safe_response_id(slot) {
                        return Err("required node response identifier has an invalid type".into());
                    }
                    continue;
                }
                if !enc && require_encrypted && p == "sealed" && !slot.is_null() {
                    if !slot.is_boolean() {
                        return Err("required node response sealed flag must be boolean".into());
                    }
                    continue;
                }
                visit_shape(
                    slot,
                    sch,
                    schemas,
                    fields,
                    workspace,
                    key,
                    enc,
                    require_encrypted,
                    event_payload,
                    touched,
                )?;
            }
        }
    }
    if let Some(sender) = mail_sender {
        v["from_client"] = Value::String(sender);
    } else if encrypted_mail
        && let Some(content) = v
            .get("body")
            .and_then(Value::as_str)
            .and_then(|body| body.strip_prefix(MAIL_CONTENT))
        && let Ok(content) = serde_json::from_str::<MailContent>(content)
    {
        v["body"] = Value::String(content.body);
        if schema == "CoordinationMessage" {
            v["from_client"] = Value::String(content.from_client);
        }
    }
    Ok(())
}

fn schema_uses_opaque_json(definition: &Value) -> bool {
    definition.get("$ref").and_then(Value::as_str) == Some("#/components/schemas/JsonElement")
        || definition
            .get("oneOf")
            .or_else(|| definition.get("anyOf"))
            .and_then(Value::as_array)
            .is_some_and(|variants| variants.iter().any(schema_uses_opaque_json))
}

fn safe_response_id(value: &Value) -> bool {
    value.as_u64().is_some()
        || value.as_str().is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        })
}

#[allow(clippy::too_many_arguments)]
fn visit_shape(
    value: &mut Value,
    definition: &Value,
    schemas: &Value,
    fields: &[Field],
    workspace: &str,
    key: Option<&WorkspaceKey>,
    enc: bool,
    required: bool,
    event_payload: bool,
    touched: &mut Vec<String>,
) -> Result<(), String> {
    if value.is_null() {
        return Ok(());
    }
    if definition.get("type").and_then(Value::as_str) == Some("null") {
        return Err("non-null value does not match the nullable schema branch".into());
    }
    if let Some(name) = definition
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("#/components/schemas/"))
    {
        let definition = schemas
            .get(name)
            .ok_or("required node response schema is unavailable")?;
        return if definition.get("properties").is_some_and(Value::is_object) {
            visit(
                value,
                name,
                schemas,
                fields,
                workspace,
                key,
                enc,
                required,
                event_payload,
                touched,
            )
        } else {
            visit_shape(
                value,
                definition,
                schemas,
                fields,
                workspace,
                key,
                enc,
                required,
                event_payload,
                touched,
            )
        };
    }
    if let Some(variants) = definition
        .get("oneOf")
        .or_else(|| definition.get("anyOf"))
        .and_then(Value::as_array)
    {
        for variant in variants {
            let mut candidate = value.clone();
            let mut changed = Vec::new();
            match visit_shape(
                &mut candidate,
                variant,
                schemas,
                fields,
                workspace,
                key,
                enc,
                required,
                event_payload,
                &mut changed,
            ) {
                Ok(()) => {
                    *value = candidate;
                    touched.extend(changed);
                    return Ok(());
                }
                Err(error) if is_content_failure(&error) => return Err(error),
                Err(_) => {}
            }
        }
        return Err("required node response has an unsupported field type".into());
    }
    if let Some(items) = definition.get("items") {
        if let Some(values) = value.as_array_mut() {
            for item in values {
                visit_shape(
                    item,
                    items,
                    schemas,
                    fields,
                    workspace,
                    key,
                    enc,
                    required,
                    event_payload,
                    touched,
                )?;
            }
            return Ok(());
        }
        return if required && !enc {
            Err("required node response field must be an array".into())
        } else {
            Ok(())
        };
    }
    if !required || enc {
        return Ok(());
    }
    let matches_type = |kind: &str| match kind {
        "string" => value.is_string(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        _ => false,
    };
    let valid = definition.get("type").is_some_and(|kind| {
        kind.as_str().is_some_and(matches_type)
            || kind
                .as_array()
                .is_some_and(|types| types.iter().filter_map(Value::as_str).any(matches_type))
    });
    if !valid
        || definition
            .get("enum")
            .and_then(Value::as_array)
            .is_some_and(|values| !values.contains(value))
    {
        return Err(
            "required node response contains an unclassified value or invalid field type".into(),
        );
    }
    Ok(())
}

// Backend event payloads add these fixed aliases to their typed snapshots.
// visit_event authenticates reason/note separately; IDs and fences stay metadata.
fn event_payload_alias(schema: &str, property: &str, value: &Value) -> bool {
    let known = match schema {
        "CoordinationClaim" => matches!(property, "claim_id" | "reason"),
        "CoordinationQueueEntry" => matches!(property, "claim_id" | "fence" | "reason"),
        "CoordinationRequest" => matches!(property, "claim_id" | "fence" | "reason" | "note"),
        _ => false,
    };
    known
        && (value.is_null()
            || match property {
                "claim_id" => {
                    value.as_u64().is_some()
                        || value.as_str().is_some_and(|id| {
                            !id.is_empty()
                                && id.len() <= 128
                                && id
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_-:.".contains(&b))
                        })
                }
                "fence" => value.as_u64().is_some(),
                "reason" | "note" => value.is_string(),
                _ => false,
            })
}

/// Conflict holders are compatibility JSON in the published contract, but their
/// note is the original encrypted claim note. Never treat that slot as metadata.
fn transform_conflict_entry(
    value: &mut Value,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    required: bool,
) -> Result<(), String> {
    if value.is_null() {
        return Ok(());
    }
    let Some(object) = value.as_object_mut() else {
        return if required {
            Err("required node conflict holder must be an object".into())
        } else {
            Ok(())
        };
    };
    if required {
        for (name, slot) in object.iter() {
            let valid = match name.as_str() {
                "dirty" => slot.is_null() || slot.is_boolean(),
                "note" => slot.is_null() || slot.is_string(),
                "paths" => {
                    slot.is_null()
                        || slot
                            .as_array()
                            .is_some_and(|values| values.iter().all(Value::is_string))
                }
                "claim_id" | "priority_of" => {
                    slot.is_null() || slot.is_string() || slot.is_number()
                }
                "path" | "held_path" | "session" | "mode" | "purpose" | "expires_at" => {
                    slot.is_null() || slot.is_string()
                }
                _ => false,
            };
            if !valid {
                return Err("required node conflict contains unclassified content".into());
            }
        }
    }
    if let Some(note) = object.get_mut("note") {
        decrypt_event_field(note, "note", workspace, key, required)?;
    }
    Ok(())
}
fn transform_conflict_array(
    value: &mut Value,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    required: bool,
) -> Result<(), String> {
    if value.is_null() {
        return Ok(());
    }
    let Some(values) = value.as_array_mut() else {
        return if required {
            Err("required node conflicts must be an array".into())
        } else {
            Ok(())
        };
    };
    for value in values {
        transform_conflict_entry(value, workspace, key, required)?;
    }
    Ok(())
}

pub(crate) fn transform_error_details(
    value: &mut Value,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    required: bool,
) -> Result<(), String> {
    if value.is_null() {
        return Ok(());
    }
    let Some(object) = value.as_object_mut() else {
        return if required {
            Err("required node error details must be classified metadata".into())
        } else {
            Ok(())
        };
    };
    for (name, slot) in object {
        match name.as_str() {
            "min_protocol" | "max_protocol"
                if slot
                    .as_u64()
                    .is_some_and(|version| (1..=u64::from(u16::MAX)).contains(&version)) => {}
            "supported_protocols"
                if slot.as_array().is_some_and(|versions| {
                    (1..=2).contains(&versions.len())
                        && versions.iter().enumerate().all(|(index, version)| {
                            version.as_u64().is_some_and(|version| {
                                (1..=u64::from(u16::MAX)).contains(&version)
                                    && (index == 0
                                        || versions[index - 1]
                                            .as_u64()
                                            .is_some_and(|previous| previous < version))
                            })
                        })
                }) => {}
            "selected_protocol" if slot.is_null() => {}
            "current_revision"
                if slot.as_u64().is_some_and(|revision| {
                    (1..=lockyard_core::catalog::MAX_CATALOG_REVISION).contains(&revision)
                }) => {}
            "conflicts" => transform_conflict_array(slot, workspace, key, required)?,
            "priority_of" if slot.is_null() || slot.as_u64().is_some() => {}
            "reason" => decrypt_event_field(slot, "reason", workspace, key, required)?,
            "path" | "fence" | "current_fence" | "expected_version" | "current_version"
            | "actual_version" | "version" | "retry_after" | "until" | "expires_at" | "session"
            | "owner_session" | "owner" | "id" | "key" | "status" | "available" | "repository"
                if slot.is_null() || slot.is_string() || slot.is_number() || slot.is_boolean() => {}
            "paths" | "holders"
                if slot.is_null()
                    || slot
                        .as_array()
                        .is_some_and(|values| values.iter().all(Value::is_string)) => {}
            _ if required => return Err("required node error contains unclassified details".into()),
            _ => {}
        }
    }
    Ok(())
}

fn additional_node_content(schema: &str, property: &str) -> Option<&'static str> {
    match (schema, property) {
        ("CoordinationRenewWrite" | "CoordinationClaim", "hold_reason") => Some("hold_reason"),
        (
            "CoordinationTakeoverWrite"
            | "CoordinationDirtyPathsWrite"
            | "CoordinationFreezeWrite"
            | "CoordinationFreezeResult"
            | "CoordinationDirtyPathReply"
            | "CoordinationDirtyPath",
            "reason",
        ) => Some("reason"),
        ("CoordinationClaim", "takeover_reason") => Some("reason"),
        ("CoordinationBoardHistory", "value") => Some("value"),
        ("CoordinationLostEvent", "note") => Some("note"),
        ("RegistryItemDto", "legacy_raw") => Some("legacy_raw"),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn visit_event(
    value: &mut Value,
    schema: &str,
    schemas: &Value,
    fields: &[Field],
    workspace: &str,
    key: Option<&WorkspaceKey>,
    required: bool,
    touched: &mut Vec<String>,
) -> Result<(), String> {
    let kind = value[if schema == "RegistryEventDto" {
        "op"
    } else {
        "type"
    }]
    .as_str()
    .unwrap_or_default()
    .to_string();
    if schema == "RegistryEventDto" {
        let reason_name = selected_field(fields, schema, "reason", value).unwrap_or("reason");
        if let Some(reason) = value.get_mut("reason") {
            let system_reason = match kind.as_str() {
                "lease_expired" => Some("assignment lease expired"),
                "verify_expired" => Some("verify_by expired"),
                "legacy_verdict_expired" => Some("14 days without verdict"),
                _ => None,
            };
            if !reason.is_null()
                && !system_reason.is_some_and(|expected| reason.as_str() == Some(expected))
            {
                decrypt_event_field_alias(
                    reason,
                    reason_name,
                    (kind == "owner_closed" && reason_name == "owner_word").then_some("value"),
                    workspace,
                    key,
                    required,
                    true,
                )?;
            }
        }
        if let Some(payload) = value.get_mut("payload") {
            visit(
                payload,
                "RegistryItemDto",
                schemas,
                fields,
                workspace,
                key,
                false,
                required,
                true,
                touched,
            )?;
        }
        return Ok(());
    }
    let payload_schema = match kind.as_str() {
        "task.offered" | "task.claim" | "task.beat" | "task.done" | "task.accept"
        | "task.reject" | "task.fail" | "task.cancel" | "task.handoff" | "task.take"
        | "task.decline" | "task.expired" => Some("CoordinationTask"),
        "board.changed" => Some("CoordinationBoardValue"),
        "zone.requested" | "zone.answered" => Some("CoordinationRequest"),
        "zone.queued" | "zone.dequeued" => Some("CoordinationQueueEntry"),
        "zone.claimed" | "zone.released" | "zone.expired" | "zone.lost" | "zone.granted"
        | "zone.handover" | "zone.takeover" => Some("CoordinationClaim"),
        "admin.freeze" => Some("CoordinationFreezeResult"),
        "bus.message" | "bus.ack" => Some("CoordinationMessage"),
        "bus.unread"
        | "bus.seen"
        | "bus.handled"
        | "bus.delivery_claimed"
        | "bus.imported"
        | "presence.activity"
        | "presence.heartbeat"
        | "presence.unavailable"
        | "zone.catalog"
        | "zone.dirty"
        | "zone.dirty_adopted"
        | "zone.dirty_disowned"
        | "integration.github" => None,
        _ if required => {
            return Err("required node encryption does not support this event payload type".into());
        }
        _ => None,
    };
    if let Some(payload) = value.get_mut("payload") {
        if let Some(payload_schema) = payload_schema {
            visit(
                payload,
                payload_schema,
                schemas,
                fields,
                workspace,
                key,
                false,
                required,
                true,
                touched,
            )?;
            // The server's request event copies the already-encrypted text into its note alias.
            if matches!(kind.as_str(), "zone.requested" | "zone.answered")
                && let Some(note) = payload.get_mut("note")
            {
                decrypt_stream_field(note, "text", workspace, key, required)?;
            }
            if kind.starts_with("zone.")
                && let Some(reason) = payload.get_mut("reason")
            {
                let is_system = matches!(
                    (kind.as_str(), reason.as_str().unwrap_or_default()),
                    (
                        "zone.claimed",
                        "claimed" | "add_path" | "renewed" | "meta_updated"
                    ) | (
                        "zone.released",
                        "narrowed" | "released" | "idle" | "expired" | "unused_grant"
                    ) | ("zone.lost", "taken")
                        | ("zone.granted", "granted")
                        | ("zone.handover", "offered" | "accepted" | "returned")
                        | ("zone.expired", "expired" | "unused_grant")
                        | ("zone.queued", "short_wait" | "add_path" | "queued")
                        | (
                            "zone.dequeued",
                            "left_queue" | "claim_ended" | "already_held" | "expired"
                        )
                        | ("zone.requested", "requested")
                        | ("zone.answered", "answered")
                );
                if !is_system {
                    decrypt_stream_field(reason, "reason", workspace, key, required)?;
                }
            }
        } else if required {
            validate_metadata_event(&kind, payload)?;
        }
    }
    Ok(())
}

fn validate_metadata_event(kind: &str, value: &Value) -> Result<(), String> {
    // Service notifications contain no user content and are deliberately opaque.
    if matches!(kind, "bus.delivery_claimed" | "bus.imported") {
        return Ok(());
    }
    let object = value
        .as_object()
        .ok_or("required node metadata event must be an object")?;
    if kind == "bus.unread" {
        for (name, item) in object {
            let valid = match name.as_str() {
                "id" | "thread_id" => item.as_i64().is_some(),
                "reply_to" => item.is_null() || item.as_i64().is_some(),
                "urgent" => item.is_boolean(),
                "from" | "from_alias" | "to" | "address" | "kind" | "needs" | "created_at"
                | "role" => item.is_null() || item.is_string(),
                _ => false,
            };
            if !valid {
                return Err("required node bus.unread contains invalid metadata".into());
            }
        }
        return Ok(());
    }
    let fields: &[&str] = match kind {
        "bus.unread" => &["to"],
        "bus.seen" => &["seen"],
        "bus.handled" => &["handled"],
        "bus.delivery_claimed" => &["ids"],
        "bus.imported" => &["threads", "board", "tasks"],
        "presence.activity" => &["session", "claim_id", "last_seen"],
        "presence.heartbeat" => &["session", "state", "last_seen"],
        "presence.unavailable" => &["session", "state"],
        "zone.catalog" => &[
            "updated_at",
            "repository",
            "revision",
            "format",
            "key_id",
            "content_sha256",
        ],
        "zone.dirty" | "zone.dirty_adopted" | "zone.dirty_disowned" => {
            &["session", "paths", "repository"]
        }
        "integration.github" => &[
            "provider",
            "to",
            "item_id",
            "repository",
            "commit_sha",
            "event_key",
            "occurred_at",
            "attention_required",
            "delivery_mode",
            "provider_url",
        ],
        _ => return Err("required node metadata event kind is unsupported".into()),
    };
    let id = |v: &Value| {
        v.as_u64().is_some()
            || v.as_str().is_some_and(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-:.".contains(&b))
            })
    };
    let session = |v: &Value| {
        v.as_str().is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        })
    };
    let positive_decimal = |s: &str, max: usize| {
        !s.is_empty()
            && s.len() <= max
            && s.as_bytes()[0] != b'0'
            && s.bytes().all(|b| b.is_ascii_digit())
    };
    for (name, item) in object {
        if !fields.contains(&name.as_str()) {
            return Err("required node metadata event contains an unsupported field".into());
        }
        let valid = match name.as_str() {
            "revision" => item.as_u64().is_some_and(|revision| {
                (1..=lockyard_core::catalog::MAX_CATALOG_REVISION).contains(&revision)
            }),
            "format" => item.as_str() == Some(lockyard_core::catalog::CATALOG_FORMAT),
            "key_id" => item.as_str().is_some_and(|id| {
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            }),
            "content_sha256" => item.as_str().is_some_and(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }),
            "seen" | "handled" => item
                .as_array()
                .is_some_and(|a| a.iter().all(|v| v.as_i64().is_some())),
            "ids" => item.as_array().is_some_and(|a| a.iter().all(id)),
            "claim_id" => id(item),
            "session" | "to" => session(item),
            "item_id" => item
                .as_str()
                .and_then(|s| s.strip_prefix("D-"))
                .is_some_and(|s| positive_decimal(s, 19)),
            "commit_sha" => item.as_str().is_some_and(|s| {
                s.len() == 40
                    && s.bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            }),
            "event_key" => item.as_str().is_some_and(|s| {
                let parts = s.split(':').collect::<Vec<_>>();
                matches!(
                    parts.first().copied(),
                    Some("workflow_run" | "check_run" | "pull_request_review")
                ) && matches!(parts.len(), 2 | 3)
                    && positive_decimal(parts[1], 19)
                    && (parts.len() == 2 || positive_decimal(parts[2], 10))
            }),
            "provider_url" => item.as_str().is_some_and(|s| {
                s == format!(
                    "https://github.com/{}/commit/{}/checks",
                    object
                        .get("repository")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    object
                        .get("commit_sha")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                )
            }),
            "threads" | "board" | "tasks" => item.as_u64().is_some(),
            "paths" => item.as_array().is_some_and(|a| {
                a.iter().all(|v| {
                    v.as_str()
                        .is_some_and(|s| s.len() <= 1024 && !s.chars().any(char::is_control))
                })
            }),
            "last_seen" | "updated_at" | "occurred_at" => item
                .as_str()
                .is_some_and(|s| s.len() <= 40 && lockyard_core::proto::parse_rfc3339(s).is_some()),
            "state" => matches!(
                item.as_str(),
                Some("working" | "idle" | "ended" | "api_failure")
            ),
            "provider" => item.as_str() == Some("github"),
            "attention_required" => item.as_bool() == Some(true),
            "delivery_mode" => item.as_str() == Some("metadata"),
            "repository" => {
                if kind == "zone.catalog" {
                    item.is_null()
                        || item.as_str().is_some_and(|repository| {
                            repository.is_empty()
                                || lockyard_core::repository::validate_id(repository).is_ok()
                        })
                } else if kind == "integration.github" {
                    item.as_str().is_some_and(|s| {
                        s.len() <= 200
                            && s.split('/').count() == 2
                            && s.split('/').all(|part| {
                                !part.is_empty()
                                    && !matches!(part, "." | "..")
                                    && part
                                        .bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                            })
                    })
                } else {
                    item.is_null()
                        || item.as_str().is_some_and(|s| {
                            !s.is_empty()
                                && s.len() <= 255
                                && s.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                        })
                }
            }
            _ => false,
        };
        if !valid {
            return Err("required node metadata event contains an invalid field type".into());
        }
    }
    Ok(())
}

fn decrypt_event_field(
    value: &mut Value,
    name: &str,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    required: bool,
) -> Result<(), String> {
    decrypt_event_field_alias(value, name, None, workspace, key, required, false)
}

fn decrypt_stream_field(
    value: &mut Value,
    name: &str,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    required: bool,
) -> Result<(), String> {
    decrypt_event_field_alias(value, name, None, workspace, key, required, true)
}

fn decrypt_compatible(
    key: &WorkspaceKey,
    workspace: &str,
    name: &str,
    alternate: Option<&str>,
    text: &str,
) -> Result<String, String> {
    if name == "owner_word" && alternate == Some("value") {
        decrypt_owner_compatible(|field| key.decrypt(workspace, field, text))
    } else {
        key.decrypt(workspace, name, text)
            .map_err(|_| "content_authentication_failed".into())
    }
}

fn decrypt_owner_compatible(
    mut decrypt: impl FnMut(&str) -> Result<String, String>,
) -> Result<String, String> {
    lockyard_compat::OwnerDecisionV1Reader::read(lockyard_compat::Source::Sdk, |field| {
        decrypt(field).map_err(|error| {
            // Only AES-GCM authentication failure admits the historical AAD retry.
            // Envelope/key/encoding failures must remain terminal to the reader.
            if error == "cannot decrypt" {
                "content_authentication_failed".into()
            } else {
                error
            }
        })
    })
    .map_err(|_| "content_authentication_failed".into())
}

/// Content failures are retryable at an event cursor, unlike schema/type failures.
/// Keep this classification beside the crypto errors, shared by JSON and SSE.
pub(crate) fn is_content_failure(error: &str) -> bool {
    matches!(
        error,
        "content_authentication_failed"
            | "required node response key is unavailable"
            | "required node content response failed authentication"
            | "required node content response contains plaintext"
            | "required node event content failed authentication"
            | "required node event key is unavailable"
            | "required node event content contains plaintext"
            | "event content key is unavailable"
            | "event content failed authentication"
    )
}

fn decrypt_event_field_alias(
    value: &mut Value,
    name: &str,
    alternate: Option<&str>,
    workspace: &str,
    key: Option<&WorkspaceKey>,
    required: bool,
    retry_content: bool,
) -> Result<(), String> {
    if value.is_null() || value.as_str() == Some("") {
        return Ok(());
    }
    let Some(text) = value.as_str() else {
        return if required {
            Err("required node event content must be text".into())
        } else {
            Ok(())
        };
    };
    if text.starts_with(PREFIX) {
        let owner_context = name == "owner_word" && alternate == Some("value");
        *value = Value::String(match key {
            Some(key) => match decrypt_compatible(key, workspace, name, alternate, text) {
                Ok(plain) => plain,
                Err(_) if owner_context => return Err("content_authentication_failed".into()),
                Err(_) if required => {
                    return Err("required node event content failed authentication".into());
                }
                Err(_) if retry_content => return Err("event content failed authentication".into()),
                Err(_) => "[cannot decrypt]".into(),
            },
            None if owner_context => return Err("content_authentication_failed".into()),
            None if required => return Err("required node event key is unavailable".into()),
            None if retry_content => return Err("event content key is unavailable".into()),
            None => "[locked]".into(),
        });
    } else if required {
        return Err("required node event content contains plaintext".into());
    }
    Ok(())
}

// Series operations carry public control metadata only. A report or decision is an
// identifier, never a text body. Reject invalid values before transport or journaling.
fn series_metadata(schema: &str, field: &str, value: &Value) -> bool {
    let text = value.as_str().unwrap_or_default();
    let name = || {
        (1..=128).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    match (schema, field) {
        ("SeriesGrant", "decision")
        | ("SeriesIncident", "evidence")
        | ("SeriesVerdict", "report")
        | ("SeriesPrincipal", "session")
        | ("SeriesMember", "task") => name(),
        ("SeriesPrincipal", "token") => {
            text.len() == 36
                && text.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                })
        }
        ("SeriesMember", "risk") => matches!(
            text,
            "ordinary"
                | "critical"
                | "money"
                | "rng"
                | "math"
                | "rights"
                | "guard"
                | "hook"
                | "contract"
                | "migration"
        ),
        ("SeriesGrant", "previous") => value.is_null() || crate::registry::series_ulid(text),
        ("SeriesGrant", "until") => value.is_string() && safe_timestamp(value),
        ("SeriesIncident", "kind") => matches!(text, "technical" | "policy" | "recovered"),
        ("SeriesIncident", "provider") => matches!(text, "glm" | "grok"),
        ("SeriesVerdict", "verdict") => matches!(text, "pass" | "reject"),
        ("SeriesVerdict", "high") => value.as_u64().is_some_and(|n| n <= i32::MAX as u64),
        ("SeriesAccept", "version") => value
            .as_u64()
            .is_some_and(|n| (1..=i32::MAX as u64).contains(&n)),
        ("SeriesVerdict", "criteriaMet") | ("SeriesGrant", "revoked") => value.is_boolean(),
        ("SeriesIncident" | "SeriesVerdict" | "SeriesAccept", "snapshot") => {
            crate::registry::series_digest(value, 64)
        }
        ("SeriesGrant", "members") | ("SeriesMember", "contributors") => value
            .as_array()
            .is_some_and(|a| a.len() <= 100 && a.iter().all(Value::is_object)),
        ("SeriesGrant", "lead") => value.is_object(),
        ("SeriesGrant", "coordinator") => value.is_null() || value.is_object(),
        _ => false,
    }
}

/// Fail closed when a newer endpoint or an unclassified arbitrary JSON slot could bypass
/// the embedded content map. Ordinary coordination identifiers remain routing metadata.
fn validate_request_shape(
    value: &Value,
    definition: &Value,
    schemas: &Value,
    schema_name: Option<&str>,
) -> Result<(), String> {
    if value.is_null() {
        return Ok(());
    }
    if definition.get("format").and_then(Value::as_str) == Some("date-time")
        && !safe_timestamp(value)
    {
        return Err(
            "required node timestamps must be canonical UTC text or bounded epoch milliseconds"
                .into(),
        );
    }
    if let Some(name) = definition
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("#/components/schemas/"))
    {
        return validate_request_shape(value, &schemas[name], schemas, Some(name));
    }
    if let Some(variants) = definition
        .get("oneOf")
        .or_else(|| definition.get("anyOf"))
        .and_then(Value::as_array)
    {
        return if variants
            .iter()
            .any(|variant| validate_request_shape(value, variant, schemas, schema_name).is_ok())
        {
            Ok(())
        } else {
            Err("required node request has an unsupported field type".into())
        };
    }
    if let Some(variants) = definition.get("enum").and_then(Value::as_array) {
        return if variants.contains(value) {
            Ok(())
        } else {
            Err("required node request has an unsupported enum value".into())
        };
    }
    if let Some(items) = definition.get("items") {
        let values = value
            .as_array()
            .ok_or("required node request has an unsupported field type")?;
        for item in values {
            validate_request_shape(item, items, schemas, None)?;
        }
        return Ok(());
    }
    if let Some(properties) = definition.get("properties").and_then(Value::as_object) {
        let object = value
            .as_object()
            .ok_or("required node request must be an object")?;
        if let Some(name) = schema_name.filter(|name| name.starts_with("Series")) {
            if object
                .iter()
                .any(|(field, item)| !series_metadata(name, field, item))
            {
                return Err("invalid public series metadata".into());
            }
        }
        for (name, item) in object {
            let child = properties
                .get(name)
                .ok_or("required node request contains an unclassified field")?;
            if name == "meta"
                && schema_name == Some("CoordinationClaimWrite")
                && safe_start_work_meta(item)
            {
                continue;
            }
            if matches!(name.as_str(), "meta" | "hold_until_ref" | "legacy_raw") && !item.is_null()
            {
                return Err("required node request cannot send unclassified metadata".into());
            }
            if name == "sealed" {
                if !item.is_null() && !item.is_boolean() {
                    return Err("required node request sealed flag must be boolean".into());
                }
                continue;
            }
            if name == "value" {
                if !item.is_null() && !item.is_string() {
                    return Err("required node content must be serialized to text locally".into());
                }
                continue;
            }
            if name == "ids" && child.get("items").is_none() && !item.is_null() {
                if !item
                    .as_array()
                    .is_some_and(|entries| entries.iter().all(safe_response_id))
                {
                    return Err("required node request identifiers must be a typed list".into());
                }
                continue;
            }
            // This legacy DTO models activity as arbitrary JSON. Only the fixed public
            // liveness fields are valid in a node job; tool arguments and metadata aren't.
            if name == "activity" && !item.is_null() {
                let object = item
                    .as_object()
                    .ok_or("required node activity must be an approved liveness object")?;
                if object.iter().any(|(key, value)| match key.as_str() {
                    "tool_running" => !value.is_boolean(),
                    "tool_started_at" => !safe_timestamp(value),
                    "state" => {
                        !value.is_null()
                            && !matches!(
                                value.as_str(),
                                Some("working" | "idle" | "ended" | "api_failure")
                            )
                    }
                    "meta" => !safe_activity_meta(value),
                    _ => true,
                }) {
                    return Err(
                        "required node request cannot send arbitrary activity metadata".into(),
                    );
                }
            } else {
                validate_request_shape(item, child, schemas, None)?;
            }
        }
    } else {
        let supported_type = |kind: &str| match kind {
            "string" => value.is_string(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            _ => false,
        };
        let valid = definition.get("type").is_some_and(|kind| {
            kind.as_str().is_some_and(supported_type)
                || kind
                    .as_array()
                    .is_some_and(|kinds| kinds.iter().filter_map(Value::as_str).any(supported_type))
        });
        if !valid {
            return Err("required node request cannot send unclassified metadata or an unsupported field type".into());
        }
    }
    Ok(())
}

fn safe_timestamp(value: &Value) -> bool {
    const MAX: i64 = 253_402_300_799_999;
    value.is_null()
        || value
            .as_i64()
            .is_some_and(|stamp| (0..=MAX).contains(&stamp))
        || value.as_str().is_some_and(|text| {
            text.len() <= 24
                && lockyard_core::proto::parse_rfc3339(text).is_some_and(|stamp| {
                    (0..=MAX).contains(&stamp) && lockyard_core::proto::rfc3339(stamp) == text
                })
        })
}

/// Bounded process identity and a composite attempt's random correlation marker.
fn safe_start_work_meta(value: &Value) -> bool {
    value.as_object().is_some_and(|object| {
        !object.is_empty()
            && object.iter().all(|(name, value)| match name.as_str() {
                "session_label" => {
                    value.is_null()
                        || value.as_str().is_some_and(|label| {
                            !label.is_empty()
                                && label.len() <= 64
                                && label.bytes().all(|byte| {
                                    byte.is_ascii_alphanumeric() || b" _-.:@/".contains(&byte)
                                })
                        })
                }
                "parent_pid" | "pid" => value.as_u64().is_some_and(|pid| pid <= u32::MAX as u64),
                "lockyard_start_work_nonce" => value.as_str().is_some_and(|nonce| {
                    nonce.len() == 26
                        && nonce.as_bytes()[0] <= b'7'
                        && nonce
                            .bytes()
                            .all(|byte| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&byte))
                }),
                _ => false,
            })
    })
}

fn safe_activity_meta(value: &Value) -> bool {
    value.is_null()
        || value.as_object().is_some_and(|object| {
            object.iter().all(|(key, value)| match key.as_str() {
                "level" => matches!(value.as_str(), Some("ok" | "warn" | "hold" | "critical")),
                "memory_available" | "memory_total" | "disk_free" | "temp_free" | "swap_used"
                | "cpus" => value.is_null() || value.as_u64().is_some(),
                "load" => value
                    .as_f64()
                    .is_some_and(|load| load.is_finite() && load >= 0.0),
                _ => false,
            })
        })
}

pub(crate) fn validate_required_route(method: &str, route: &str) -> Result<(), String> {
    let (_, api) = parsed()?;
    let (normalized, query) = route.split_once('?').unwrap_or((route, ""));
    if normalized == "/api/v1/zones/catalog" {
        return if matches!(method, "GET" | "POST") && query.is_empty() {
            Ok(())
        } else {
            Err("catalog_invalid".into())
        };
    }
    // Legacy bulk imports contain untyped JSON/legacy_raw outside the content table.
    // A remote job must use the typed, encrypted operations instead.
    if normalized.starts_with("/api/v1/import/") || normalized == "/api/v1/registry/import" {
        return Err("required node encryption does not support legacy bulk imports".into());
    }
    let operation = api["paths"]
        .as_object()
        .ok_or("bad OpenAPI paths")?
        .iter()
        .filter(|(path, _)| openapi_path_matches(path, normalized))
        .find_map(|(_, operations)| operations.get(method.to_ascii_lowercase()))
        .ok_or("required node encryption does not support this API operation")?;
    let mut namespace_probe_seen = false;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let name = pair.split('=').next().unwrap_or_default();
        if name == "namespace_probe" {
            // RepositoryTransport uses this fixed capability marker for both HTTP and the
            // local daemon. It carries no content and is intentionally absent from OpenAPI.
            // Keep the daemon negotiation intact without opening arbitrary query metadata.
            if method != "GET"
                || normalized != "/api/v1/zones/claims"
                || pair != "namespace_probe=1"
                || namespace_probe_seen
            {
                return Err("required node request contains an invalid namespace probe".into());
            }
            namespace_probe_seen = true;
            continue;
        }
        if name == "q" {
            return Err("required node encryption forbids sending full-text searches to the cloud; filter decrypted items locally".into());
        }
        if !operation
            .get("parameters")
            .and_then(Value::as_array)
            .is_some_and(|params| {
                params
                    .iter()
                    .any(|parameter| parameter["in"] == "query" && parameter["name"] == name)
            })
        {
            return Err("required node request contains an unclassified query parameter".into());
        }
    }
    Ok(())
}
#[derive(Clone)]
pub struct WorkspaceKey([u8; 32]);
impl WorkspaceKey {
    pub fn from_entropy(e: [u8; 32]) -> Self {
        Self(e)
    }
    pub fn generate() -> Result<(Self, String), String> {
        let mut e = [0; 32];
        SystemRandom::new()
            .fill(&mut e)
            .map_err(|_| "system random source failed")?;
        let k = Self(e);
        let p = k.phrase();
        Ok((k, p))
    }
    pub fn from_phrase(p: &str) -> Result<Self, String> {
        let words = WORDS.lines().collect::<Vec<_>>();
        let parts = p
            .to_ascii_lowercase()
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>();
        if parts.len() != 24 {
            return Err("the recovery phrase must contain 24 words".into());
        }
        let mut bits = Vec::new();
        for w in parts {
            let n = words
                .iter()
                .position(|x| **x == w)
                .ok_or("unknown recovery word")?;
            for b in (0..11).rev() {
                bits.push(((n >> b) & 1) as u8)
            }
        }
        let mut e = [0; 32];
        for (i, b) in bits[..256].iter().enumerate() {
            e[i / 8] |= b << (7 - i % 8)
        }
        let sum = digest::digest(&digest::SHA256, &e);
        for i in 0..8 {
            if bits[256 + i] != (sum.as_ref()[i / 8] >> (7 - i % 8)) & 1 {
                return Err("recovery phrase checksum is invalid".into());
            }
        }
        Ok(Self(e))
    }
    pub fn phrase(&self) -> String {
        entropy_to_phrase(&self.0)
    }
    pub fn store_for_workspace(&self, workspace: &str) -> Result<(), String> {
        let destination = Self::storage_path(workspace)?;
        let directory = destination.parent().ok_or("invalid key directory")?;
        #[cfg(unix)]
        {
            use std::fs;
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(directory)
                .map_err(|_| "cannot create key directory")?;
            for path in [
                directory.parent().ok_or("invalid key directory")?,
                directory,
            ] {
                let metadata =
                    fs::symlink_metadata(path).map_err(|_| "cannot inspect key directory")?;
                if !metadata.is_dir()
                    || metadata.file_type().is_symlink()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || fs::canonicalize(path).map_err(|_| "cannot inspect key directory")? != path
                {
                    return Err(
                        "key directory must be owned and cannot contain symbolic links".into(),
                    );
                }
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|_| "cannot secure key directory")?;
            }
        }
        #[cfg(windows)]
        lockyard_core::windows::private_dir(directory)
            .map_err(|_| "cannot secure key directory")?;
        self.copy_to_private(&destination)
    }
    /// Location of the current workspace key; no key bytes or recovery words are returned.
    pub fn storage_path(workspace: &str) -> Result<std::path::PathBuf, String> {
        #[cfg(not(test))]
        use std::path::PathBuf;
        if workspace.is_empty()
            || !workspace
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("invalid workspace id for local key storage".into());
        }
        // Unit tests exercise real key files without changing process-wide environment.
        #[cfg(test)]
        let base = crate::test_support::key_config_home();
        #[cfg(not(test))]
        let base = match std::env::var_os("XDG_CONFIG_HOME") {
            Some(p) if !p.is_empty() => PathBuf::from(p),
            _ => PathBuf::from(lockyard_core::paths::home_dir().ok_or("HOME is not set")?)
                .join(".config"),
        };
        if !base.is_absolute() {
            return Err("workspace key directory must be absolute".into());
        }
        Ok(base.join("lockyard/keys").join(format!("{workspace}.key")))
    }
    pub fn load_for_workspace(workspace: &str) -> Result<Option<Self>, String> {
        Self::load_private(&Self::storage_path(workspace)?)
    }
    /// Bounded file-descriptor validation prevents symlink, FIFO and metadata replacement races.
    pub fn load_private(path: &std::path::Path) -> Result<Option<Self>, String> {
        use std::io::Read;
        let mut options = StateOpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        }
        let file = match options.open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("cannot read workspace key".into()),
        };
        let metadata = file
            .metadata()
            .map_err(|_| "cannot inspect workspace key")?;
        if !metadata.is_file() {
            return Err("workspace key must be a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o777 != 0o600 || metadata.uid() != unsafe { libc::geteuid() } {
                return Err("workspace key must be owned by this user with mode 0600".into());
            }
        }
        let mut bytes = Vec::with_capacity(33);
        file.take(33)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read workspace key")?;
        if bytes.len() != 32 {
            return Err("workspace key file has an invalid length".into());
        }
        let mut raw = [0; 32];
        raw.copy_from_slice(&bytes);
        bytes.fill(0);
        Ok(Some(Self(raw)))
    }

    /// Stage a key for an explicitly authorized endpoint in a caller-created private directory.
    /// The key is never returned as text, and an existing destination is never replaced.
    #[cfg(unix)]
    pub fn copy_to_private(&self, destination: &std::path::Path) -> Result<(), String> {
        use std::{
            fs,
            io::Write,
            os::unix::fs::{MetadataExt, OpenOptionsExt},
        };
        if !destination.is_absolute() {
            return Err("key destination must be absolute".into());
        }
        let parent = destination.parent().ok_or("invalid key destination")?;
        let metadata =
            fs::symlink_metadata(parent).map_err(|_| "key staging directory unavailable")?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err("key staging directory must be private and owned".into());
        }
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "key staging random source unavailable")?;
        let staged = parent.join(format!(".lykey-stage-{}", base64url(&nonce)));
        let mut file = StateOpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&staged)
            .map_err(|_| "cannot create private key copy")?;
        let result: Result<(), String> = (|| {
            file.write_all(&self.0)
                .map_err(|_| "cannot write private key copy")?;
            file.sync_all()
                .map_err(|_| "cannot sync private key copy")?;
            // Only a complete, fsynced file can become the final name. link is atomic
            // and create-only: another key at the destination is never overwritten.
            fs::hard_link(&staged, destination).map_err(|_| "cannot publish private key copy")?;
            fs::File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| "cannot sync key staging directory")?;
            Ok(())
        })();
        // A crash before publication can leave only a private, ignored temporary.
        // After publication, even a directory-sync failure must retain the complete key.
        let removed = fs::remove_file(&staged);
        let synced = fs::File::open(parent).and_then(|dir| dir.sync_all());
        result?;
        removed.map_err(|_| "cannot remove private key staging file")?;
        synced.map_err(|_| "cannot sync key staging directory")?;
        Ok(())
    }

    #[cfg(windows)]
    pub fn copy_to_private(&self, destination: &std::path::Path) -> Result<(), String> {
        use std::io::Write;
        if !destination.is_absolute() {
            return Err("key destination must be absolute".into());
        }
        let parent = destination.parent().ok_or("invalid key destination")?;
        lockyard_core::windows::require_private(parent)
            .map_err(|_| "key staging directory must be private and owned")?;
        lockyard_core::windows::reject_reparse(destination)
            .map_err(|_| "key destination contains reparse points")?;
        let staged = parent.join(format!(".lykey-stage-{}", crate::ulid()));
        let result = (|| {
            let mut file = StateOpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staged)
                .map_err(|_| "cannot create private key copy")?;
            file.write_all(&self.0)
                .and_then(|()| file.sync_all())
                .map_err(|_| "cannot write private key copy")?;
            lockyard_core::windows::rename_create_only(&staged, destination)
                .map_err(|_| "cannot publish private key copy")?;
            Ok(())
        })();
        let _ = std::fs::remove_file(staged);
        result
    }
    pub fn key_id(&self) -> String {
        let k = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        base64url(&hmac::sign(&k, LABEL).as_ref()[..8])
    }
    /// Derive a purpose-bound child key without exposing master key bytes.
    /// High-rate protocols must give every encrypted record its own unique context.
    pub fn derive_context(&self, domain: &[u8], context: &[u8]) -> Result<Self, String> {
        struct KeyLength;
        impl ring::hkdf::KeyType for KeyLength {
            fn len(&self) -> usize {
                32
            }
        }
        if domain.is_empty() || domain.len() > 128 || context.len() > 64 * 1024 {
            return Err("invalid key derivation context".into());
        }
        let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, domain);
        let prk = salt.extract(&self.0);
        let info = [context];
        let expanded = prk
            .expand(&info, KeyLength)
            .map_err(|_| "key derivation failed")?;
        let mut key = [0; 32];
        expanded
            .fill(&mut key)
            .map_err(|_| "key derivation failed")?;
        Ok(Self(key))
    }
    pub fn encrypt(&self, w: &str, f: &str, p: &str) -> Result<String, String> {
        let mut n = [0; 12];
        SystemRandom::new()
            .fill(&mut n)
            .map_err(|_| "system random source failed")?;
        let k = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &self.0).map_err(|_| "invalid key")?,
        );
        let mut b = p.as_bytes().to_vec();
        k.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(n),
            aead::Aad::from(aad(w, f)),
            &mut b,
        )
        .map_err(|_| "encryption failed")?;
        let mut x = n.to_vec();
        x.extend(b);
        Ok(format!("{PREFIX}{}.{}", self.key_id(), base64url(&x)))
    }
    /// Authenticate with this purpose-derived key without exposing its bytes.
    pub fn sign_hmac(&self, message: &[u8]) -> String {
        base64url(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &self.0), message).as_ref())
    }
    /// Verify the full canonical 32-byte tag in constant time.
    pub fn verify_hmac(&self, message: &[u8], tag: &str) -> Result<(), String> {
        let tag = unbase64url(tag)?;
        if tag.len() != 32 {
            return Err("invalid authentication tag".into());
        }
        hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, &self.0), message, &tag)
            .map_err(|_| "authentication failed".into())
    }
    pub fn decrypt(&self, w: &str, f: &str, v: &str) -> Result<String, String> {
        let x = v.strip_prefix(PREFIX).ok_or("not encrypted")?;
        let (id, b) = x.split_once('.').ok_or("invalid envelope")?;
        if id != self.key_id() {
            return Err("wrong encryption key".into());
        }
        let mut b = unbase64url(b)?;
        if b.len() < 28 {
            return Err("invalid envelope".into());
        }
        let n: [u8; 12] = b[..12].try_into().map_err(|_| "invalid nonce")?;
        let k = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &self.0).map_err(|_| "invalid key")?,
        );
        let o = k
            .open_in_place(
                aead::Nonce::assume_unique_for_key(n),
                aead::Aad::from(aad(w, f)),
                &mut b[12..],
            )
            .map_err(|_| "cannot decrypt")?;
        String::from_utf8(o.to_vec()).map_err(|_| "invalid utf8".into())
    }
}
fn aad(w: &str, f: &str) -> Vec<u8> {
    [w.as_bytes(), &[0], f.as_bytes()].concat()
}
fn entropy_to_phrase(e: &[u8; 32]) -> String {
    let w = WORDS.lines().collect::<Vec<_>>();
    let c = digest::digest(&digest::SHA256, e);
    (0..24)
        .map(|i| {
            let mut n = 0;
            for j in 0..11 {
                let p = i * 11 + j;
                let b = if p < 256 {
                    (e[p / 8] >> (7 - p % 8)) & 1
                } else {
                    (c.as_ref()[(p - 256) / 8] >> (7 - (p - 256) % 8)) & 1
                };
                n = (n << 1) | b as usize
            }
            w[n]
        })
        .collect::<Vec<_>>()
        .join(" ")
}
fn base64url(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut o = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((*c.get(1).unwrap_or(&0) as u32) << 8)
            | *c.get(2).unwrap_or(&0) as u32;
        o.push(T[((n >> 18) & 63) as usize] as char);
        o.push(T[((n >> 12) & 63) as usize] as char);
        if c.len() > 1 {
            o.push(T[((n >> 6) & 63) as usize] as char)
        }
        if c.len() > 2 {
            o.push(T[(n & 63) as usize] as char)
        }
    }
    o
}
fn unbase64url(s: &str) -> Result<Vec<u8>, String> {
    let mut o = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err("bad base64".into()),
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            o.push((acc >> bits) as u8)
        }
    }
    if base64url(&o) != s {
        return Err("noncanonical base64".into());
    }
    Ok(o)
}

#[cfg(windows)]
use lockyard_core::windows::OpenOptions as StateOpenOptions;
#[cfg(unix)]
use std::fs::OpenOptions as StateOpenOptions;

#[cfg(test)]
mod w4_owner_contract_tests {
    use super::*;

    #[test]
    fn mail_push_required_full_unread_and_opaque_service_events() {
        let key = WorkspaceKey::from_entropy([31; 32]);
        let payload = serde_json::json!({"id":5000000000i64,"thread_id":5000000000i64,
            "reply_to":null,"from":"bob","from_alias":null,"to":"alice","address":null,
            "urgent":false,"kind":"ask","needs":"reply","created_at":"2026-11-16T01:02:03Z","role":"recipient"});
        let check = |payload: Value, kind: &str| {
            let mut page =
                serde_json::json!([{"seq":1,"type":kind,"session":"alice","payload":payload}]);
            transform_fields_policy(
                &mut page,
                "GET",
                "/api/v1/events",
                "w",
                Some(&key),
                false,
                true,
            )
        };
        check(payload.clone(), "bus.unread").unwrap();
        check(serde_json::json!({"to":"alice"}), "bus.unread").unwrap();
        for name in ["id", "thread_id", "reply_to"] {
            let mut invalid = payload.clone();
            invalid[name] = "42".into();
            assert!(
                check(invalid, "bus.unread").is_err(),
                "numeric field {name}"
            );
        }
        for name in [
            "from",
            "from_alias",
            "to",
            "address",
            "kind",
            "needs",
            "created_at",
            "role",
        ] {
            let mut nullable = payload.clone();
            nullable[name] = Value::Null;
            check(nullable, "bus.unread").unwrap();
            let mut invalid = payload.clone();
            invalid[name] = 42.into();
            assert!(
                check(invalid, "bus.unread").is_err(),
                "metadata field {name}"
            );
        }
        for (kind, payload) in [
            ("bus.delivery_claimed", serde_json::json!({"ids":[42]})),
            (
                "bus.imported",
                serde_json::json!({"threads":1,"board":0,"tasks":2}),
            ),
        ] {
            check(payload, kind).unwrap();
            check(serde_json::json!({"future":"opaque metadata"}), kind).unwrap();
        }
    }

    #[test]
    fn mail_push_required_event_metadata_and_handled_contract() {
        let key = WorkspaceKey::from_entropy([31; 32]);
        let body = key.encrypt("w", "body", "private").unwrap();
        let payload = serde_json::json!({"id":5000000000i64,"thread_id":5000000000i64,"reply_to":42,
            "from":"bob","from_alias":"Reviewer","to":"*","address":"@zone:client","recipients":["alice"],
            "urgent":true,"role":"recipient","body":body});
        for kind in ["bus.message", "bus.ack"] {
            let mut event =
                serde_json::json!([{"seq":1,"type":kind,"session":"alice","payload":payload}]);
            transform_fields_policy(
                &mut event,
                "GET",
                "/api/v1/events",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            assert_eq!(event[0]["payload"]["body"], "private");
            assert_eq!(event[0]["payload"]["address"], "@zone:client");
            assert_eq!(event[0]["payload"]["from_alias"], "Reviewer");
        }
        for (kind, payload) in [
            (
                "bus.handled",
                serde_json::json!({"handled":[5000000000i64]}),
            ),
            ("bus.seen", serde_json::json!({"seen":[5000000000i64]})),
        ] {
            let mut event =
                serde_json::json!([{"seq":2,"type":kind,"session":"alice","payload":payload}]);
            transform_fields_policy(
                &mut event,
                "GET",
                "/api/v1/events",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            event[0]["payload"]["unclassified"] = true.into();
            assert!(
                transform_fields_policy(
                    &mut event,
                    "GET",
                    "/api/v1/events",
                    "w",
                    Some(&key),
                    false,
                    true
                )
                .is_err()
            );
        }
    }

    #[test]
    fn owner_close_canonical_aad_round_trips_across_rust_and_web() {
        let key = WorkspaceKey::from_entropy([18; 32]);
        let mut value =
            serde_json::json!({"owner_word":"owner approved", "expected_version":1, "direct":true});
        transform_fields_policy(
            &mut value,
            "POST",
            "/api/v1/registry/items/FE-1/owner-close",
            "w",
            Some(&key),
            true,
            true,
        )
        .unwrap();
        assert_eq!(
            key.decrypt("w", "owner_word", value["owner_word"].as_str().unwrap())
                .unwrap(),
            "owner approved"
        );
        let wrong = WorkspaceKey::from_entropy([19; 32]);
        let mut tampered = serde_json::json!({"id":"FE-1","evidence":[{"kind":"decision","source":"direct_owner","value":wrong.encrypt("w","owner_word","private").unwrap()}]});
        assert!(
            transform_fields_policy(
                &mut tampered,
                "GET",
                "/api/v1/registry/items/FE-1",
                "w",
                Some(&key),
                false,
                false
            )
            .is_err(),
            "owner-context auth failures must not become display placeholders"
        );
        decision_without_owner_source_never_reads_owner_word_aad();
    }

    fn decision_without_owner_source_never_reads_owner_word_aad() {
        let key = WorkspaceKey::from_entropy([18; 32]);
        let mut value = serde_json::json!({"id":"FE-1", "evidence":[{"kind":"decision", "source":"agent", "value":key.encrypt("w", "owner_word", "private").unwrap()}]});
        assert!(
            transform_fields_policy(
                &mut value,
                "GET",
                "/api/v1/registry/items/FE-1",
                "w",
                Some(&key),
                false,
                true
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_legacy_fallback_only_retries_aead_authentication_failures() {
        let key = WorkspaceKey::from_entropy([96; 32]);
        let wrong_key = WorkspaceKey::from_entropy([97; 32]);
        for envelope in [
            "lyenc1.bad.bad".into(),
            format!("lyenc1.{}.!", key.key_id()),
            format!("lyenc1.{}.{}", key.key_id(), base64url(&[0; 27])),
            wrong_key.encrypt("w", "value", "approval").unwrap(),
        ] {
            let mut attempts = Vec::new();
            let result = decrypt_owner_compatible(|field| {
                attempts.push(field.to_string());
                key.decrypt("w", field, &envelope)
            });
            assert_eq!(result.unwrap_err(), "content_authentication_failed");
            assert_eq!(attempts, ["owner_word"], "invalid envelope was retried");
        }
        for (aad, expected) in [
            ("owner_word", vec!["owner_word"]),
            ("value", vec!["owner_word", "value"]),
        ] {
            let envelope = key.encrypt("w", aad, "approval").unwrap();
            let mut attempts = Vec::new();
            let result = decrypt_owner_compatible(|field| {
                attempts.push(field.to_string());
                key.decrypt("w", field, &envelope)
            });
            assert_eq!(result.unwrap(), "approval");
            assert_eq!(attempts, expected);
        }
        let mut attempts = Vec::new();
        assert_eq!(
            decrypt_owner_compatible(|field| {
                attempts.push(field.to_string());
                Err("invalid utf8".into())
            })
            .unwrap_err(),
            "content_authentication_failed"
        );
        assert_eq!(attempts, ["owner_word"]);
    }

    #[test]
    fn selector_manifest_rejects_unsupported_versions_and_ambiguous_conditions() {
        let selector = serde_json::json!({"schema":"RegistryEvidenceDto","property":"value","name":"owner_word","when":{"kind":["decision"],"source":["direct_owner","relayed_owner"]}});
        let valid = serde_json::json!({"version":2,"protocol_min":2,"fields":[],"clear":[],"selectors":[selector]});
        assert!(serde_json::from_value::<FieldMap>(valid.clone()).is_ok());
        let mut invalid = Vec::new();
        for (property, value) in [
            ("version", serde_json::json!(1)),
            ("version", serde_json::json!(3)),
            ("protocol_min", serde_json::json!(1)),
        ] {
            let mut manifest = valid.clone();
            manifest[property] = value;
            invalid.push(manifest);
        }
        for when in [
            serde_json::json!({}),
            serde_json::json!({"kind":[]}),
            serde_json::json!({"kind":"decision"}),
            serde_json::json!({"kind":["decision","decision"]}),
            serde_json::json!({"kind":[1]}),
        ] {
            let mut manifest = valid.clone();
            manifest["selectors"][0]["when"] = when;
            invalid.push(manifest);
        }
        let mut unknown = valid.clone();
        unknown["selectors"][0]["unless"] = serde_json::json!({"kind":["commit"]});
        invalid.push(unknown);
        for (property, value) in [
            ("schema", "UnknownDto"),
            ("property", "body"),
            ("name", "body"),
        ] {
            let mut manifest = valid.clone();
            manifest["selectors"][0][property] = serde_json::json!(value);
            invalid.push(manifest);
        }
        let mut unknown_condition = valid.clone();
        unknown_condition["selectors"][0]["when"]["unknown"] = serde_json::json!(["decision"]);
        invalid.push(unknown_condition);
        let mut duplicate = valid.clone();
        duplicate["selectors"]
            .as_array_mut()
            .unwrap()
            .push(selector);
        invalid.push(duplicate);
        for manifest in invalid {
            assert!(
                serde_json::from_value::<FieldMap>(manifest.clone()).is_err(),
                "accepted invalid selector manifest: {manifest}"
            );
        }
        assert!(serde_json::from_str::<FieldMap>(r#"{"version":2,"protocol_min":2,"fields":[],"selectors":[{"schema":"RegistryEvidenceDto","property":"value","name":"owner_word","when":{"kind":["commit"],"kind":["decision"],"source":["direct_owner","relayed_owner"]}}]}"#).is_err(), "duplicate context predicates must not silently replace one another");
    }

    #[test]
    fn selector_manifest_is_the_source_of_owner_context() {
        let key = WorkspaceKey::from_entropy([90; 32]);
        let map: FieldMap = serde_json::from_value(serde_json::json!({"fields":[{"schema":"RegistryEvidenceDto","property":"value","name":"value"}]})).unwrap();
        let (_, api) = parsed().unwrap();
        let envelope = key.encrypt("w", "owner_word", "approval").unwrap();
        let mut evidence =
            serde_json::json!({"kind":"decision","source":"direct_owner","value":envelope});
        assert!(
            visit(
                &mut evidence,
                "RegistryEvidenceDto",
                &api["components"]["schemas"],
                &map.fields,
                "w",
                Some(&key),
                false,
                true,
                false,
                &mut Vec::new()
            )
            .is_err(),
            "without the selector, generic evidence.value must not accept owner_word AAD"
        );
        let contextual_map: FieldMap = serde_json::from_value(serde_json::json!({
            "version":2,"protocol_min":2,
            "fields":[{"schema":"RegistryEvidenceDto","property":"value","name":"value"}],
            "selectors":[{"schema":"RegistryEvidenceDto","property":"value","name":"owner_word","when":{"kind":["decision"],"source":["direct_owner","relayed_owner"]}}]
        })).unwrap();
        for source in ["direct_owner", "relayed_owner"] {
            for aad in ["owner_word", "value"] {
                let mut evidence = serde_json::json!({"kind":"decision","source":source,"value":key.encrypt("w", aad, "approval").unwrap()});
                visit(
                    &mut evidence,
                    "RegistryEvidenceDto",
                    &api["components"]["schemas"],
                    &contextual_map.fields,
                    "w",
                    Some(&key),
                    false,
                    true,
                    false,
                    &mut Vec::new(),
                )
                .unwrap();
                assert_eq!(evidence["value"], "approval");
            }
        }
        for (kind, source) in [
            ("commit", "direct_owner"),
            ("decision", "agent"),
            ("decision", "direct_owner_extra"),
        ] {
            let mut evidence = serde_json::json!({"kind":kind,"source":source,"value":key.encrypt("w", "owner_word", "approval").unwrap()});
            assert!(
                visit(
                    &mut evidence,
                    "RegistryEvidenceDto",
                    &api["components"]["schemas"],
                    &contextual_map.fields,
                    "w",
                    Some(&key),
                    false,
                    true,
                    false,
                    &mut Vec::new()
                )
                .is_err()
            );
        }
        let event_map: FieldMap = serde_json::from_value(serde_json::json!({
            "version":2,"protocol_min":2,"fields":[],"selectors":[
                {"schema":"RegistryEventDto","property":"reason","name":"owner_word","when":{"op":["owner_closed"]}}
            ]
        })).unwrap();
        let mut event = serde_json::json!({"op":"owner_closed","reason":key.encrypt("other-workspace", "owner_word", "approval").unwrap()});
        assert!(
            visit_event(
                &mut event,
                "RegistryEventDto",
                &api["components"]["schemas"],
                &event_map.fields,
                "w",
                Some(&key),
                false,
                &mut Vec::new()
            )
            .is_err(),
            "confirmed owner-close content must fail authentication even outside required encryption mode"
        );
    }

    #[test]
    fn complete_openapi_protocol_and_drain_metadata_work_in_required_mode() {
        let key = WorkspaceKey::from_entropy([91; 32]);
        let mut protocol = serde_json::json!({"selected_protocol":2,"min_protocol":1,"max_protocol":2,"capabilities":["zone_catalog_v1","content_selectors_v1","drain_v1"]});
        transform_fields_policy(
            &mut protocol,
            "GET",
            "/api/v1/protocol",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        let request = serde_json::json!({"scope":"workspace","instance_id":"11111111-1111-1111-1111-111111111111","timeout_seconds":30});
        let mut outbound = request.clone();
        transform_fields_policy(
            &mut outbound,
            "POST",
            "/api/v1/admin/drain",
            "w",
            Some(&key),
            true,
            true,
        )
        .unwrap();
        assert_eq!(outbound, request);
        for invalid in [
            serde_json::json!({"scope":"workspace","workspace_id":"foreign"}),
            serde_json::json!({"scope":"global"}),
            serde_json::json!({"scope":"workspace","timeout_seconds":"private text"}),
            serde_json::json!({"scope":"workspace"}),
            serde_json::json!({"scope":"workspace","instance_id":"11111111-1111-1111-1111-111111111111","timeout_seconds":121}),
        ] {
            let mut invalid = invalid;
            assert!(
                transform_fields_policy(
                    &mut invalid,
                    "POST",
                    "/api/v1/admin/drain",
                    "w",
                    Some(&key),
                    true,
                    true
                )
                .is_err()
            );
        }
        let mut status = serde_json::json!({"id":"22222222-2222-2222-2222-222222222222","instance_id":"11111111-1111-1111-1111-111111111111","scope":"workspace","state":"draining","started_at":"2026-11-08T00:00:00Z","deadline_at":"2026-11-08T00:00:30Z","active_http":1,"active_workers":0,"active_transports":0,"timed_out":false});
        for (method, route) in [
            ("POST", "/api/v1/admin/drain"),
            (
                "GET",
                "/api/v1/admin/drain/22222222-2222-2222-2222-222222222222",
            ),
        ] {
            validate_required_route(method, route).unwrap();
            transform_fields_policy(&mut status, method, route, "w", Some(&key), false, true)
                .unwrap();
        }
    }
    #[test]
    fn inline_drain_metadata_rejects_null_and_non_uuid_instance_ids() {
        let definition = serde_json::json!({
            "type":"object","additionalProperties":false,"required":["scope","instance_id"],
            "properties":{"scope":{"type":"string","enum":["workspace","instance"]},"instance_id":{"type":"string","format":"uuid"}}
        });
        for invalid in [
            serde_json::json!({"scope":null,"instance_id":null}),
            serde_json::json!({"scope":"workspace","instance_id":"private free text"}),
        ] {
            assert!(
                validate_inline_metadata_request(&invalid, &definition, &serde_json::json!({}))
                    .is_err(),
                "invalid instance metadata was accepted: {invalid}"
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn current_key_read_is_bounded_private_and_uses_opened_descriptor() {
        use std::{
            fs,
            os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
        };
        let directory = std::env::temp_dir().join(format!("lockyard-key-read-{}", crate::ulid()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let path = directory.join("key");
        WorkspaceKey::from_entropy([91; 32])
            .copy_to_private(&path)
            .unwrap();
        assert_eq!(
            WorkspaceKey::load_private(&path).unwrap().unwrap().key_id(),
            WorkspaceKey::from_entropy([91; 32]).key_id()
        );
        // A crash between final create-only link and temporary unlink must remain readable.
        let orphan = directory.join("orphan");
        fs::hard_link(&path, &orphan).unwrap();
        assert!(WorkspaceKey::load_private(&path).unwrap().is_some());
        let link = directory.join("link");
        symlink(&path, &link).unwrap();
        assert!(WorkspaceKey::load_private(&link).is_err());
        assert!(WorkspaceKey::load_private(&directory).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(WorkspaceKey::load_private(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, [1; 33]).unwrap();
        assert!(WorkspaceKey::load_private(&path).is_err());
        fs::remove_dir_all(directory).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn key_copy_publishes_complete_bytes_once_and_ignores_interrupted_temporary() {
        use std::{
            fs,
            os::unix::fs::{DirBuilderExt, PermissionsExt},
        };
        let directory =
            std::env::temp_dir().join(format!("lockyard-key-publish-{}", crate::ulid()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let orphan = directory.join(".lykey-stage-interrupted-fixture");
        lockyard_core::fsio::replace(&orphan, &[1; 16], 0o600).unwrap();
        let destination = directory.join("fixture-workspace.key");
        let left = destination.clone();
        let right = destination.clone();
        let first =
            std::thread::spawn(move || WorkspaceKey::from_entropy([94; 32]).copy_to_private(&left));
        let second = std::thread::spawn(move || {
            WorkspaceKey::from_entropy([95; 32]).copy_to_private(&right)
        });
        let (first, second) = (first.join().unwrap(), second.join().unwrap());
        assert_ne!(first.is_ok(), second.is_ok());
        let actual = fs::read(&destination).unwrap();
        assert!(actual == [94; 32] || actual == [95; 32]);
        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            WorkspaceKey::from_entropy([96; 32])
                .copy_to_private(&destination)
                .is_err()
        );
        assert_eq!(fs::read(&destination).unwrap(), actual);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
        fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn encrypted_envelopes_reject_alternate_unused_base64_bits() {
        let key = WorkspaceKey::from_entropy([93; 32]);
        let envelope = key.encrypt("fixture-workspace", "body", "a").unwrap();
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut altered = envelope.as_bytes().to_vec();
        let last = altered.last_mut().unwrap();
        let index = alphabet
            .iter()
            .position(|character| character == last)
            .unwrap();
        *last = alphabet[index | 1];
        assert_ne!(altered, envelope.as_bytes());
        assert_eq!(
            key.decrypt("fixture-workspace", "body", &envelope).unwrap(),
            "a"
        );
        assert!(
            key.decrypt(
                "fixture-workspace",
                "body",
                &String::from_utf8(altered).unwrap()
            )
            .is_err()
        );
        assert!(unbase64url("A").is_err());
        assert!(unbase64url("AB").is_err());
    }
    #[test]
    fn content_table_entries_exist_and_free_text_is_explicit() {
        let api: Value = serde_json::from_str(OPENAPI).unwrap();
        let table: Value = serde_json::from_str(FIELDS).unwrap();
        let schemas = api["components"]["schemas"].as_object().unwrap();
        let fields = table["fields"].as_array().unwrap();
        let clear = table["clear"].as_array().unwrap();
        for entry in fields.iter().chain(clear) {
            let schema = entry["schema"].as_str().unwrap();
            let prop = entry["property"].as_str().unwrap();
            assert!(
                schemas
                    .get(schema)
                    .is_some_and(|s| s["properties"].get(prop).is_some()),
                "missing {schema}.{prop}"
            );
        }
        let mut covered = fields
            .iter()
            .chain(clear)
            .map(|e| {
                (
                    e["schema"].as_str().unwrap(),
                    e["property"].as_str().unwrap(),
                )
            })
            .collect::<std::collections::HashSet<_>>();
        // EP-10 ProblemDetails is explicit clear protocol metadata, outside content transforms.
        covered.extend([
            ("ApiProblem", "title"),
            ("ApiProblem", "detail"),
            ("ApiProblemError", "message"),
        ]);
        let inherited = covered
            .iter()
            .filter(|(schema, _)| *schema == "CoordinationClaim")
            .map(|(_, property)| ("CoordinationClaimReceipt", *property))
            .collect::<Vec<_>>();
        covered.extend(inherited);
        let likely_free = [
            "body",
            "text",
            "reply",
            "brief",
            "report",
            "reason",
            "accept",
            "acceptance",
            "title",
            "value",
            "resolution",
            "purpose",
            "comment",
        ];
        for (schema, def) in schemas {
            if let Some(props) = def["properties"].as_object() {
                for (prop, spec) in props {
                    let stringy = spec["type"] == "string"
                        || spec["type"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|x| x == "string"));
                    if stringy && likely_free.contains(&prop.as_str()) {
                        assert!(
                            covered.contains(&(schema.as_str(), prop.as_str())),
                            "unclassified free text {schema}.{prop}"
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn owner_close_word_uses_canonical_owner_context() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let mut request = serde_json::json!({
            "owner_word": "approved by owner", "expected_version": 1, "direct": true
        });
        transform_fields_policy(
            &mut request,
            "POST",
            "/api/v1/registry/items/FE-1/owner-close",
            "w",
            Some(&key),
            true,
            true,
        )
        .unwrap();
        let envelope = request["owner_word"].as_str().unwrap();
        assert_eq!(
            key.decrypt("w", "owner_word", envelope).unwrap(),
            "approved by owner"
        );
        assert!(key.decrypt("w", "value", envelope).is_err());
        let mut response = serde_json::json!({
            "id": "FE-1", "evidence": [{"kind": "decision", "source":"direct_owner", "value": envelope}]
        });
        transform_fields_policy(
            &mut response,
            "GET",
            "/api/v1/registry/items/FE-1",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(response["evidence"][0]["value"], "approved by owner");
    }

    #[test]
    fn owner_close_reads_both_cli_and_browser_contexts_without_aliasing_other_content() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let (map, api) = parsed().unwrap();
        for context in ["value", "owner_word"] {
            let envelope = key.encrypt("w", context, "owner approval").unwrap();
            let mut response = serde_json::json!({
                "id": "FE-1", "evidence": [{"kind": "decision", "source":"direct_owner", "value": envelope}]
            });
            transform_fields_policy(
                &mut response,
                "GET",
                "/api/v1/registry/items/FE-1",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            assert_eq!(response["evidence"][0]["value"], "owner approval");

            let mut event = serde_json::json!({"op": "owner_closed", "reason": envelope});
            visit_event(
                &mut event,
                "RegistryEventDto",
                &api["components"]["schemas"],
                &map.fields,
                "w",
                Some(&key),
                true,
                &mut Vec::new(),
            )
            .unwrap();
            assert_eq!(event["reason"], "owner approval");
        }

        let envelope = key.encrypt("w", "owner_word", "owner approval").unwrap();
        let mut request = serde_json::json!({"owner_word": envelope, "expected_version": 1});
        transform_fields_policy(
            &mut request,
            "POST",
            "/api/v1/registry/items/FE-1/owner-close",
            "w",
            Some(&key),
            true,
            true,
        )
        .unwrap();
        assert_eq!(request["owner_word"], envelope);

        let mut unrelated = serde_json::json!({
            "id": "FE-1", "evidence": [{"kind": "commit", "value": envelope}]
        });
        assert!(
            transform_fields_policy(
                &mut unrelated,
                "GET",
                "/api/v1/registry/items/FE-1",
                "w",
                Some(&key),
                false,
                true,
            )
            .is_err()
        );
        let mut event = serde_json::json!({"op": "review_done", "reason": envelope});
        assert!(
            visit_event(
                &mut event,
                "RegistryEventDto",
                &api["components"]["schemas"],
                &map.fields,
                "w",
                Some(&key),
                true,
                &mut Vec::new(),
            )
            .is_err()
        );
    }

    #[test]
    fn required_partial_zone_mutations_classify_paths_and_remaining_claim_receipts() {
        let key = WorkspaceKey::from_entropy([18; 32]);
        for (method, route, mut body) in [
            (
                "POST",
                "/api/v1/zones/claims/7/narrow",
                serde_json::json!({"except":["src/private"],"fence":1}),
            ),
            (
                "POST",
                "/api/v1/zones/claims/7/handover",
                serde_json::json!({"to":"bob","paths":["src/a"],"fence":1}),
            ),
            (
                "POST",
                "/api/v1/zones/claims/7/takeover",
                serde_json::json!({"reason":"silent holder","paths":["src/b"]}),
            ),
            (
                "DELETE",
                "/api/v1/zones/claims/7",
                serde_json::json!({"paths":["src/a"],"fence":1}),
            ),
        ] {
            transform_fields_policy(&mut body, method, route, "w", Some(&key), true, true).unwrap();
            assert!(body.get("except").is_some() || body.get("paths").is_some());
        }
        let mut remaining =
            serde_json::json!({"id":7,"session":"alice","paths":["src/b"],"fence":2});
        transform_fields_policy(
            &mut remaining,
            "DELETE",
            "/api/v1/zones/claims/7",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(remaining["paths"], serde_json::json!(["src/b"]));
        let mut deleted = serde_json::json!({"id":7,"deleted":true,"paths":["src/b"]});
        transform_fields_policy(
            &mut deleted,
            "DELETE",
            "/api/v1/zones/claims/7",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(deleted["paths"], serde_json::json!(["src/b"]));
    }

    #[test]
    fn takeover_force_stays_a_clear_boolean_while_reason_is_encrypted() {
        let key = WorkspaceKey::from_entropy([21; 32]);
        let mut body = serde_json::json!({"reason": "silent holder", "force": true});
        transform_fields_policy(
            &mut body,
            "POST",
            "/api/v1/zones/claims/7/takeover",
            "w",
            Some(&key),
            true,
            true,
        )
        .unwrap();
        assert_eq!(body["force"], true);
        let reason = body["reason"].as_str().unwrap();
        assert!(reason.starts_with(PREFIX), "{reason}");
        assert_eq!(key.decrypt("w", "reason", reason).unwrap(), "silent holder");
    }

    #[test]
    fn encrypted_session_identity_rejects_unsupported_labels_before_mutation() {
        let key = WorkspaceKey::from_entropy([20; 32]);
        let original = serde_json::json!({"paths":["src"],"note":"work","meta":{"session_label":"Ревью","pid":17}});
        let mut request = original.clone();
        let error = transform_fields_policy(
            &mut request,
            "POST",
            "/api/v1/zones/claims",
            "w",
            Some(&key),
            true,
            false,
        )
        .unwrap_err();
        assert!(error.contains("session_label"), "{error}");
        assert_eq!(request, original);
    }

    #[test]
    fn session_note_cannot_restore_unclassified_metadata() {
        for identity in [
            serde_json::json!({"session_label":"chat","admin":true}),
            serde_json::json!({"pid":"not a pid"}),
        ] {
            let note =
                serde_json::json!({"$lockyard_session_v1":identity,"text":"work"}).to_string();
            let mut claim = serde_json::json!({"paths":["src"],"note":note});
            transform_fields_policy(
                &mut claim,
                "GET",
                "/api/v1/zones/claims",
                "w",
                None,
                false,
                false,
            )
            .unwrap();
            assert_eq!(claim["note"], note);
            assert!(claim.get("meta").is_none());
        }
    }

    fn encrypt_identity_request(value: &mut Value, key: &WorkspaceKey) -> Result<(), String> {
        let identity_context = value.clone();
        value.as_object_mut().unwrap().remove("session");
        value.as_object_mut().unwrap().remove("id");
        transform_fields_policy_context(
            value,
            "POST",
            "/api/v1/zones/claims",
            "w",
            Some(key),
            true,
            true,
            Some(&identity_context),
        )
    }

    #[test]
    fn encrypted_session_identity_is_restored_in_json_and_sse_event_payloads() {
        let key = WorkspaceKey::from_entropy([19; 32]);
        let mut request = serde_json::json!({"session":"alice","paths":["src"],"note":"work", "meta":{"session_label":"chat","pid":17}});
        encrypt_identity_request(&mut request, &key).unwrap();
        for envelope in [false, true] {
            let event = serde_json::json!({"seq":1,"type":"zone.claimed","session":"alice","payload":{"claim_id":7,"session":"alice","paths":["src"],"note":request["note"],"meta":request["meta"],"reason":"claimed","fence":1}});
            let mut frame = if envelope {
                serde_json::json!([event])
            } else {
                event
            };
            transform_fields_policy(
                &mut frame,
                "GET",
                "/api/v1/events",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            let payload = if envelope {
                &frame[0]["payload"]
            } else {
                &frame["payload"]
            };
            assert_eq!(payload["note"], "work");
            assert_eq!(payload["meta"]["session_label"], "chat");
            assert_eq!(payload["meta"]["pid"], 17);
        }
    }

    #[test]
    fn survey_r2_classified_session_meta_accepts_foreign_claims_and_hides_outgoing_identity() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let meta = serde_json::json!({"session_label":"review-session", "parent_pid":123, "pid":456,
            "lockyard_start_work_nonce":"01K00000000000000000000000"});
        let mut request =
            serde_json::json!({"session":"other","paths":["src"], "note":"work", "meta":meta});
        encrypt_identity_request(&mut request, &key).unwrap();
        assert_eq!(
            request["meta"]["lockyard_start_work_nonce"],
            "01K00000000000000000000000"
        );
        assert!(
            request["meta"][SESSION_META]
                .as_str()
                .unwrap()
                .starts_with(PREFIX)
        );
        assert!(request["meta"].get("session_label").is_none());
        assert!(request["meta"].get("pid").is_none());
        assert!(request["meta"].get("parent_pid").is_none());
        assert_eq!(
            key.decrypt("w", "note", request["note"].as_str().unwrap())
                .unwrap(),
            "work"
        );
        assert!(!request.to_string().contains("review-session"));
        let peer_key = WorkspaceKey::from_entropy([9; 32]);
        let mut recovered = serde_json::json!([{"id":7,"session":"other","paths":["src"],"meta":request["meta"],"note":request["note"]}]);
        transform_fields_policy(
            &mut recovered,
            "GET",
            "/api/v1/zones/claims",
            "w",
            Some(&peer_key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(recovered[0]["session"], "other");
        assert_eq!(recovered[0]["meta"]["session_label"], "review-session");
        assert_eq!(recovered[0]["meta"]["pid"], 456);
        assert_eq!(recovered[0]["meta"]["parent_pid"], 123);
        assert_eq!(recovered[0]["note"], "work");
        let mut response =
            serde_json::json!([{"id":7,"session":"other","paths":["src"],"meta":meta}]);
        assert!(
            transform_fields_policy(
                &mut response,
                "GET",
                "/api/v1/zones/claims",
                "w",
                Some(&key),
                false,
                true,
            )
            .is_err()
        );
        for bad in [
            serde_json::json!({"session_label":"x".repeat(65)}),
            serde_json::json!({"session_label":"x\n"}),
            serde_json::json!({"pid":"123"}),
            serde_json::json!({"parent_pid":-1}),
            serde_json::json!({"pid":4294967296_u64}),
        ] {
            let mut response = serde_json::json!([{"id":7,"meta":bad}]);
            assert!(
                transform_fields_policy(
                    &mut response,
                    "GET",
                    "/api/v1/zones/claims",
                    "w",
                    Some(&key),
                    false,
                    true
                )
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn encrypted_session_meta_survives_note_changes_and_authenticates_key_and_workspace() {
        let key = WorkspaceKey::from_entropy([23; 32]);
        let mut request = serde_json::json!({"session":"other","paths":["src"],"note":"original", "meta":{"session_label":"peer-chat","pid":42}});
        encrypt_identity_request(&mut request, &key).unwrap();
        request["note"] = serde_json::json!(key.encrypt("w", "note", "edited separately").unwrap());
        let wire = serde_json::json!([{"id":7,"session":"other","paths":["src"],"meta":request["meta"],"note":request["note"]}]);
        let mut recovered = wire.clone();
        transform_fields_policy(
            &mut recovered,
            "GET",
            "/api/v1/zones/claims",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(recovered[0]["meta"]["session_label"], "peer-chat");
        assert_eq!(recovered[0]["note"], "edited separately");
        let mut legacy_note = wire.clone();
        let legacy = serde_json::json!({"$lockyard_session_v1":{"session_label":"old-chat"},"text":"old note"}).to_string();
        legacy_note[0]["note"] = serde_json::json!(key.encrypt("w", "note", &legacy).unwrap());
        transform_fields_policy(
            &mut legacy_note,
            "GET",
            "/api/v1/zones/claims",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(legacy_note[0]["meta"]["session_label"], "peer-chat");
        assert_eq!(legacy_note[0]["note"], legacy);
        let wrong_key = WorkspaceKey::from_entropy([24; 32]);
        for (workspace, decrypt_key) in [("w", &wrong_key), ("other-workspace", &key)] {
            let mut response = wire.clone();
            assert!(
                transform_fields_policy(
                    &mut response,
                    "GET",
                    "/api/v1/zones/claims",
                    workspace,
                    Some(decrypt_key),
                    false,
                    true
                )
                .is_err()
            );
        }
        // Display identity failure is isolated; the encrypted note still fails closed above.
        let mut no_note = wire.clone();
        no_note[0].as_object_mut().unwrap().remove("note");
        transform_fields_policy(
            &mut no_note,
            "GET",
            "/api/v1/zones/claims",
            "w",
            Some(&wrong_key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(no_note[0]["meta"]["identity_unavailable"], true);
    }

    #[test]
    fn round6_duplicate_nonce_invalidates_both_identities() {
        let key = WorkspaceKey::from_entropy([61; 32]);
        let mut request = serde_json::json!({"session":"alice","paths":["src"],"meta":{"session_label":"alice-chat"}});
        encrypt_identity_request(&mut request, &key).unwrap();
        let mut claims = serde_json::json!([
            {"id":42,"session":"alice","paths":["src"],"meta":request["meta"]},
            {"id":43,"session":"bob","paths":["docs"],"meta":request["meta"]}
        ]);
        transform_fields_policy(
            &mut claims,
            "GET",
            "/api/v1/zones/claims",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        for claim in claims.as_array().unwrap() {
            assert_eq!(claim["meta"]["identity_unavailable"], true);
            assert!(claim["meta"].get("session_label").is_none());
        }
    }

    #[test]
    fn round6_required_response_rejects_clear_identity() {
        let key = WorkspaceKey::from_entropy([62; 32]);
        for meta in [
            serde_json::json!({"session_label":"forged"}),
            serde_json::json!({"pid":123}),
            serde_json::json!({"parent_pid":456}),
        ] {
            let mut response =
                serde_json::json!([{"id":42,"session":"alice","paths":["src"],"meta":meta}]);
            assert!(
                transform_fields_policy(
                    &mut response,
                    "GET",
                    "/api/v1/zones/claims",
                    "w",
                    Some(&key),
                    false,
                    true
                )
                .is_err()
            );
            let mut event = serde_json::json!({"seq":1,"type":"zone.claimed","payload":{"session":"alice","claim_id":42,"meta":meta,"reason":"claimed"}});
            assert!(
                transform_fields_policy(
                    &mut event,
                    "GET",
                    "/api/v1/events",
                    "w",
                    Some(&key),
                    false,
                    true
                )
                .is_err()
            );
        }
    }

    #[test]
    fn round6_encrypted_slot_is_bounded_and_consumed_without_paths() {
        for cipher in [
            serde_json::json!(17),
            serde_json::json!({"secret":"arbitrary"}),
            serde_json::json!("plain secret"),
            serde_json::json!(format!("lyenc1.{}", "x".repeat(2048))),
        ] {
            assert!(!safe_encrypted_session_meta(
                &serde_json::json!({SESSION_META:cipher})
            ));
        }
        assert!(safe_encrypted_session_meta(
            &serde_json::json!({SESSION_META:format!("lyenc1.{}", "x".repeat(2041))})
        ));
    }

    #[test]
    fn round6_encrypted_slot_without_paths_never_reaches_json() {
        let mut value = serde_json::json!({"meta":{SESSION_META:{"secret":"arbitrary"}}});
        transform_fields_policy(
            &mut value,
            "GET",
            "/api/v1/zones/claims",
            "w",
            None,
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({"meta":{"identity_unavailable":true}})
        );
        let mut unclassified = serde_json::json!({"meta":{SESSION_META:{"secret":"arbitrary"}}});
        restore_encrypted_session_meta(
            &mut unclassified,
            "w",
            None,
            &std::collections::HashSet::new(),
        )
        .unwrap();
        assert_eq!(
            unclassified,
            serde_json::json!({"meta":{"identity_unavailable":true}})
        );
    }

    #[test]
    fn round5_identity_survives_handover_and_corrupt_peer_is_isolated() {
        let key = WorkspaceKey::from_entropy([51; 32]);
        let mut request = serde_json::json!({"session":"alice","paths":["src"],"meta":{"session_label":"alice-chat"}});
        encrypt_identity_request(&mut request, &key).unwrap();
        let wire =
            serde_json::json!({"id":42,"session":"bob","paths":["src"],"meta":request["meta"]});
        for (method, route) in [
            ("POST", "/api/v1/zones/claims/42/accept"),
            ("GET", "/api/v1/zones/claims"),
        ] {
            let mut response = if method == "POST" {
                wire.clone()
            } else {
                serde_json::json!([wire.clone()])
            };
            transform_fields_policy(&mut response, method, route, "w", Some(&key), false, true)
                .unwrap();
            let claim = if response.is_array() {
                &response[0]
            } else {
                &response
            };
            assert_eq!(claim["meta"]["session_label"], "alice-chat");
        }
        for cipher in [serde_json::json!("lyenc1.broken"), serde_json::json!(7)] {
            let mut damaged = wire.clone();
            damaged["id"] = serde_json::json!(99);
            damaged["meta"]["lockyard_start_work_nonce"] = serde_json::json!(crate::ulid());
            damaged["meta"][SESSION_META] = cipher;
            let mut response = serde_json::json!([damaged, wire.clone()]);
            transform_fields_policy(
                &mut response,
                "GET",
                "/api/v1/zones/claims",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            assert_eq!(response[0]["meta"]["identity_unavailable"], true);
            assert!(response[0]["meta"].get("session_label").is_none());
            assert_eq!(response[1]["meta"]["session_label"], "alice-chat");
        }
    }

    #[test]
    fn round5_legacy_identity_still_reads_with_original_aad() {
        let key = WorkspaceKey::from_entropy([52; 32]);
        for with_claim in [false, true] {
            let context =
                session_meta_context(&serde_json::json!({"session":"alice","id":42}), with_claim);
            let cipher = key
                .encrypt("w", &context, r#"{"session_label":"old-chat"}"#)
                .unwrap();
            let mut claim = serde_json::json!({"id":42,"session":"alice","paths":["src"],"meta":{SESSION_META:cipher}});
            transform_fields_policy(
                &mut claim,
                "GET",
                "/api/v1/zones/claims",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            assert_eq!(claim["meta"]["session_label"], "old-chat");
        }
    }

    #[test]
    fn round5_session_metadata_follows_owner_but_authenticates_nonce_and_known_claim() {
        let key = WorkspaceKey::from_entropy([41; 32]);
        for id in [None, Some(7)] {
            let mut request = serde_json::json!({"session":"alice","paths":["src"],"meta":{"session_label":"alice-chat"}});
            if let Some(id) = id {
                request["id"] = serde_json::json!(id);
            }
            encrypt_identity_request(&mut request, &key).unwrap();
            let wire = serde_json::json!({"id":7,"session":"alice","paths":["src"],"meta":request["meta"]});
            let mut valid = wire.clone();
            transform_fields_policy(
                &mut valid,
                "GET",
                "/api/v1/zones/claims",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            let mut transferred = wire.clone();
            transferred["session"] = serde_json::json!("bob");
            transform_fields_policy(
                &mut transferred,
                "GET",
                "/api/v1/zones/claims",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            assert_eq!(transferred["meta"]["session_label"], "alice-chat");
            let mut transplanted = wire.clone();
            transplanted["meta"]["lockyard_start_work_nonce"] =
                serde_json::json!("01K00000000000000000000001");
            transform_fields_policy(
                &mut transplanted,
                "GET",
                "/api/v1/zones/claims",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            assert_eq!(transplanted["meta"]["identity_unavailable"], true);
            if id.is_some() {
                let mut other = wire.clone();
                other["id"] = serde_json::json!(8);
                transform_fields_policy(
                    &mut other,
                    "GET",
                    "/api/v1/zones/claims",
                    "w",
                    Some(&key),
                    false,
                    true,
                )
                .unwrap();
                assert_eq!(other["meta"]["identity_unavailable"], true);
            }
        }
    }

    #[test]
    fn round4_note_envelope_is_ordinary_text_and_cannot_inject_identity() {
        let key = WorkspaceKey::from_entropy([42; 32]);
        let note =
            serde_json::json!({"$lockyard_session_v1":{"session_label":"forged"},"text":"keep"})
                .to_string();
        let mut claim = serde_json::json!({"id":7,"session":"alice","paths":["src"],"note":key.encrypt("w","note",&note).unwrap()});
        transform_fields_policy(
            &mut claim,
            "GET",
            "/api/v1/zones/claims",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(claim["note"], note);
        assert!(claim.get("meta").is_none());
    }

    #[test]
    fn encrypted_session_meta_rejects_unclassified_decrypted_identity() {
        let key = WorkspaceKey::from_entropy([25; 32]);
        for identity in [
            serde_json::json!({"session_label":"chat","admin":true}),
            serde_json::json!({"pid":"not a pid"}),
        ] {
            let cipher = key
                .encrypt(
                    "w",
                    &session_meta_context(&serde_json::json!({"session":"alice","id":7}), true),
                    &identity.to_string(),
                )
                .unwrap();
            let mut response = serde_json::json!([{"id":7,"session":"alice","paths":["src"],"meta":{SESSION_META:cipher}}]);
            transform_fields_policy(
                &mut response,
                "GET",
                "/api/v1/zones/claims",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            assert_eq!(response[0]["meta"]["identity_unavailable"], true);
            assert!(response[0]["meta"].get("session_label").is_none());
        }
    }

    #[test]
    fn start_work_nonce_is_classified_only_on_required_claim_requests() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let meta = serde_json::json!({"lockyard_start_work_nonce":"01K00000000000000000000000"});
        let mut request = serde_json::json!({
            "paths":["src"], "note":"private work", "ttl_minutes":30,
            "mode":"exclusive", "purpose":"work", "lazy":false, "meta":meta
        });
        encrypt_identity_request(&mut request, &key).unwrap();
        assert_eq!(request["meta"], meta);
        assert_eq!(
            key.decrypt("w", "note", request["note"].as_str().unwrap())
                .unwrap(),
            "private work"
        );
    }

    #[test]
    fn survey_r4_soft_zone_response_fields_are_classified_without_opening_unknown_fields() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let claim = serde_json::json!({"id":7,"mode":"shared","held":false,
            "idle_release_at":"2099-01-01T00:00:00Z",
            "note":key.encrypt("w", "note", "private claim").unwrap()});
        let cases = [
            (
                "GET",
                "/api/v1/zones/claims",
                serde_json::json!([claim.clone()]),
                "/0/note",
            ),
            ("POST", "/api/v1/zones/claims", claim.clone(), "/note"),
            (
                "POST",
                "/api/v1/zones/check",
                serde_json::json!([{"path":"src/a.rs","status":"held","mode":"shared","auto_grantable":false,
                "holder":{"session":"other","path":"src/a.rs","mode":"exclusive","dirty":true}}]),
                "",
            ),
            (
                "POST",
                "/api/v1/zones/requests",
                serde_json::json!({"id":4,"granted":true,"claim":claim,
                "text":key.encrypt("w", "text", "private request").unwrap()}),
                "/claim/note",
            ),
            (
                "GET",
                "/api/v1/bus/inbox",
                serde_json::json!({"messages":[{"id":1,"replied_at":1234,
                "body":key.encrypt("w", "body", "private message").unwrap()}]}),
                "/messages/0/body",
            ),
        ];
        for (method, route, wire, content) in cases {
            for required in [false, true] {
                let mut reply = wire.clone();
                transform_fields_policy(
                    &mut reply,
                    method,
                    route,
                    "w",
                    Some(&key),
                    false,
                    required,
                )
                .unwrap();
                if !content.is_empty() {
                    assert!(
                        reply
                            .pointer(content)
                            .unwrap()
                            .as_str()
                            .unwrap()
                            .starts_with("private"),
                        "{reply}"
                    );
                }
            }
            // Every top-level DTO still refuses unrelated extensions.
            let mut unknown = wire;
            let object = if unknown.is_array() {
                &mut unknown[0]
            } else {
                &mut unknown
            };
            object["unclassified"] = serde_json::json!("private");
            assert!(
                transform_fields_policy(&mut unknown, method, route, "w", Some(&key), false, true)
                    .is_err()
            );
        }
        for (route, wire) in [
            (
                "/api/v1/zones/claims",
                serde_json::json!({"id":7,"held":"private"}),
            ),
            (
                "/api/v1/zones/check",
                serde_json::json!([{"path":"src","mode":"unexpected"}]),
            ),
            (
                "/api/v1/zones/check",
                serde_json::json!([{"path":"src","auto_grantable":"private"}]),
            ),
            (
                "/api/v1/zones/check",
                serde_json::json!([{"path":"src","holder":{"dirty":"private"}}]),
            ),
            (
                "/api/v1/zones/check",
                serde_json::json!([{"path":"src","holder":{"dirty":true,"unknown":"private"}}]),
            ),
            (
                "/api/v1/zones/requests",
                serde_json::json!({"id":4,"granted":"private"}),
            ),
            (
                "/api/v1/zones/requests",
                serde_json::json!({"id":4,"claim":{"id":7,"note":"plaintext"}}),
            ),
            (
                "/api/v1/zones/requests",
                serde_json::json!({"id":4,"claim":{"id":7,"unknown":"private"}}),
            ),
            (
                "/api/v1/zones/requests",
                serde_json::json!({"id":4,"claim":{"id":7,"held":"private"}}),
            ),
        ] {
            let mut reply = wire;
            assert!(
                transform_fields_policy(&mut reply, "POST", route, "w", Some(&key), false, true)
                    .is_err(),
                "{reply}"
            );
        }
        let mut invalid_stamp =
            serde_json::json!({"messages":[{"id":1,"replied_at":{"private":"text"}}]});
        assert!(
            transform_fields_policy(
                &mut invalid_stamp,
                "GET",
                "/api/v1/bus/inbox",
                "w",
                Some(&key),
                false,
                true
            )
            .is_err()
        );
    }

    #[test]
    fn idle_release_timestamp_stays_public_in_legacy_and_required_claim_replies() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        for required in [false, true] {
            for stamp in [
                Value::Null,
                serde_json::json!(1234),
                serde_json::json!("2026-11-11T21:00:00Z"),
            ] {
                let mut reply = serde_json::json!([{
                    "id": 7, "note": key.encrypt("w", "note", "private work").unwrap(),
                    "idle_release_at": stamp
                }]);
                transform_fields_policy(
                    &mut reply,
                    "GET",
                    "/api/v1/zones/claims",
                    "w",
                    Some(&key),
                    false,
                    required,
                )
                .unwrap();
                assert_eq!(reply[0]["idle_release_at"], stamp);
                assert_eq!(reply[0]["note"], "private work");
            }
        }
        for invalid in [
            serde_json::json!(true),
            serde_json::json!({"private":"text"}),
        ] {
            let mut reply = serde_json::json!([{"id": 7, "idle_release_at": invalid}]);
            assert!(
                transform_fields_policy(
                    &mut reply,
                    "GET",
                    "/api/v1/zones/claims",
                    "w",
                    Some(&key),
                    false,
                    true
                )
                .is_err()
            );
        }
        let mut unknown = serde_json::json!([{"id": 7, "unclassified": "text"}]);
        assert!(
            transform_fields_policy(
                &mut unknown,
                "GET",
                "/api/v1/zones/claims",
                "w",
                Some(&key),
                false,
                true
            )
            .is_err()
        );
    }

    #[test]
    fn lost_claims_accept_public_release_reasons_and_still_decrypt_private_reasons() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        for reason in ["taken", "idle", "expired", "unused_grant"] {
            let mut reply = serde_json::json!([{"claim_id": 7, "reason": reason}]);
            transform_fields_policy(
                &mut reply,
                "GET",
                "/api/v1/zones/lost",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            assert_eq!(reply[0]["reason"], reason);
        }
        let mut private = serde_json::json!([{"claim_id": 7, "reason": key.encrypt("w", "reason", "private reason").unwrap()}]);
        transform_fields_policy(
            &mut private,
            "GET",
            "/api/v1/zones/lost",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(private[0]["reason"], "private reason");
        let mut plaintext = serde_json::json!([{"claim_id": 7, "reason": "private reason"}]);
        assert!(
            transform_fields_policy(
                &mut plaintext,
                "GET",
                "/api/v1/zones/lost",
                "w",
                Some(&key),
                false,
                true
            )
            .is_err()
        );
    }

    #[test]
    fn claim_creation_receipt_is_boolean_and_scoped_to_the_post_reply() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let note = key.encrypt("w", "note", "private work").unwrap();
        for created in [true, false] {
            let mut reply = serde_json::json!({"id":7, "note":note, "created":created});
            transform_fields_policy(
                &mut reply,
                "POST",
                "/api/v1/zones/claims",
                "w",
                Some(&key),
                false,
                true,
            )
            .unwrap();
            assert_eq!(reply["created"], created);
            assert_eq!(reply["note"], "private work");
        }
        for created in [
            Value::Null,
            serde_json::json!("true"),
            serde_json::json!(1),
            serde_json::json!({"secret":"text"}),
        ] {
            let mut reply = serde_json::json!({"id":7, "created":created});
            assert!(
                transform_fields_policy(
                    &mut reply,
                    "POST",
                    "/api/v1/zones/claims",
                    "w",
                    Some(&key),
                    false,
                    true
                )
                .is_err()
            );
        }
        for (method, route, encrypt, mut value) in [
            (
                "GET",
                "/api/v1/zones/claims",
                false,
                serde_json::json!([{"id":7, "created":true}]),
            ),
            (
                "POST",
                "/api/v1/zones/claims",
                true,
                serde_json::json!({"paths":["src"], "created":true}),
            ),
            (
                "POST",
                "/api/v1/zones/queue",
                false,
                serde_json::json!({"id":7, "created":true}),
            ),
            (
                "GET",
                "/api/v1/events",
                false,
                serde_json::json!([{"seq":1, "type":"zone.claimed", "payload":{"id":7, "created":true}}]),
            ),
            (
                "POST",
                "/api/v1/zones/claims",
                false,
                serde_json::json!({"id":7, "created":true, "secret":"text"}),
            ),
            (
                "POST",
                "/api/v1/zones/claims",
                false,
                serde_json::json!({"id":7, "created":true, "note":"plaintext"}),
            ),
            (
                "POST",
                "/api/v1/zones/claims",
                false,
                serde_json::json!({"id":7, "created":true, "meta":{"created":true}}),
            ),
        ] {
            assert!(
                transform_fields_policy(&mut value, method, route, "w", Some(&key), encrypt, true)
                    .is_err(),
                "accepted {method} {route}: {value}"
            );
        }
    }

    #[test]
    fn start_work_nonce_survives_required_claim_replies_and_events() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let meta = serde_json::json!({"lockyard_start_work_nonce":"01K00000000000000000000000"});
        let note = key.encrypt("w", "note", "private work").unwrap();
        let claim = serde_json::json!({
            "id":7, "session":"me", "paths":["src"], "note":note, "meta":meta
        });
        let mut response = serde_json::json!([claim]);
        transform_fields_policy(
            &mut response,
            "GET",
            "/api/v1/zones/claims",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(response[0]["meta"], meta);
        assert_eq!(response[0]["note"], "private work");

        let mut event = serde_json::json!([{
            "seq":1, "type":"zone.claimed", "payload":claim
        }]);
        transform_fields_policy(
            &mut event,
            "GET",
            "/api/v1/events",
            "w",
            Some(&key),
            false,
            true,
        )
        .unwrap();
        assert_eq!(event[0]["payload"]["meta"], meta);
        assert_eq!(event[0]["payload"]["note"], "private work");
    }

    #[test]
    fn start_work_nonce_does_not_classify_arbitrary_or_invalid_claim_metadata() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        for meta in [
            serde_json::json!({"lockyard_start_work_nonce":"01K00000000000000000000000", "secret":"private"}),
            serde_json::json!({"lockyard_start_work_nonce":"private plaintext"}),
            serde_json::json!({"lockyard_start_work_nonce":"Z1K00000000000000000000000"}),
            serde_json::json!({"lockyard_start_work_nonce":12}),
            serde_json::json!({"secret":"private"}),
            serde_json::json!({}),
        ] {
            let mut request = serde_json::json!({"paths":["src"], "meta":meta});
            assert!(
                transform_fields_policy(
                    &mut request,
                    "POST",
                    "/api/v1/zones/claims",
                    "w",
                    Some(&key),
                    true,
                    true,
                )
                .is_err(),
                "request metadata accepted: {meta}"
            );
            let mut response = serde_json::json!([{"id":7, "meta":meta}]);
            assert!(
                transform_fields_policy(
                    &mut response,
                    "GET",
                    "/api/v1/zones/claims",
                    "w",
                    Some(&key),
                    false,
                    true,
                )
                .is_err(),
                "response metadata accepted: {meta}"
            );
        }
    }

    #[test]
    fn start_work_nonce_does_not_classify_metadata_on_other_schemas() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let meta = serde_json::json!({"lockyard_start_work_nonce":"01K00000000000000000000000"});
        let mut request = serde_json::json!({"paths":["src"], "meta":meta});
        assert!(
            transform_fields_policy(
                &mut request,
                "POST",
                "/api/v1/zones/queue",
                "w",
                Some(&key),
                true,
                true,
            )
            .is_err()
        );
        let mut response = serde_json::json!([{"id":7, "meta":meta}]);
        assert!(
            transform_fields_policy(
                &mut response,
                "GET",
                "/api/v1/zones/queue",
                "w",
                Some(&key),
                false,
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn schema_response_and_request_walks_use_web_aad_names() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let mut req = serde_json::json!({"body":"hello"});
        transform_fields(
            &mut req,
            "POST",
            "/api/v1/bus/messages",
            "w",
            Some(&key),
            true,
        )
        .unwrap();
        assert!(req["body"].as_str().unwrap().starts_with(PREFIX));
        let mut res = serde_json::json!({"messages":[{"body":req["body"].clone()}]});
        transform_fields(&mut res, "GET", "/api/v1/bus/inbox", "w", Some(&key), false).unwrap();
        assert_eq!(res["messages"][0]["body"], "hello");
    }
    #[test]
    fn encrypted_mail_restores_sender_label_in_inbox_reply_and_push() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let sender = "sender-chat parent_pid=123";
        let old_body = key
            .encrypt(
                "w",
                "body",
                &format!(
                    "{MAIL_CONTENT}{}",
                    serde_json::json!({"body":"hello", "from_client":sender})
                ),
            )
            .unwrap();
        for required in [false, true] {
            for route in ["/api/v1/bus/messages", "/api/v1/bus/messages/42/reply"] {
                let mut request =
                    serde_json::json!({"to":"reader", "body":"hello", "from_client":sender});
                if route.ends_with("/reply") {
                    request.as_object_mut().unwrap().remove("to");
                }
                transform_fields_policy(
                    &mut request,
                    "POST",
                    route,
                    "w",
                    Some(&key),
                    true,
                    required,
                )
                .unwrap();
                assert!(
                    request["from_client"]
                        .as_str()
                        .unwrap()
                        .starts_with(MAIL_SENDER)
                );
                assert!(!request.to_string().contains(sender));
                assert!(!request.to_string().contains("hello"));
                for wire in [
                    serde_json::json!({"id":43, "body":request["body"], "from_client":request["from_client"]}),
                    serde_json::json!({"id":43, "body":old_body, "from_client":"unknown"}),
                ] {
                    for (method, path, mut response, pointer) in [
                        (
                            "GET",
                            "/api/v1/bus/inbox",
                            serde_json::json!({"messages":[wire.clone()]}),
                            "/messages/0",
                        ),
                        ("POST", route, wire.clone(), ""),
                        (
                            "GET",
                            "/api/v1/bus/threads/43",
                            serde_json::json!([wire.clone()]),
                            "/0",
                        ),
                        (
                            "GET",
                            "/api/v1/events",
                            serde_json::json!([{"seq":1,"type":"bus.message","payload":wire}]),
                            "/0/payload",
                        ),
                    ] {
                        transform_fields_policy(
                            &mut response,
                            method,
                            path,
                            "w",
                            Some(&key),
                            false,
                            required,
                        )
                        .unwrap();
                        let mail = response.pointer(pointer).unwrap();
                        assert_eq!(mail["body"], "hello");
                        assert_eq!(mail["from_client"], sender);
                    }
                }
            }
        }
    }

    #[test]
    fn encrypted_mail_sender_cannot_be_copied_to_another_message() {
        let key = WorkspaceKey::from_entropy([9; 32]);
        let mut request =
            serde_json::json!({"to":"reader", "body":"hello", "from_client":"sender"});
        transform_fields(
            &mut request,
            "POST",
            "/api/v1/bus/messages",
            "w",
            Some(&key),
            true,
        )
        .unwrap();

        let other_body = key.encrypt("w", "body", "hello").unwrap();
        let mut inbox = serde_json::json!({"messages":[{
            "body":other_body, "from_client":request["from_client"],
        }]});
        transform_fields(
            &mut inbox,
            "GET",
            "/api/v1/bus/inbox",
            "w",
            Some(&key),
            false,
        )
        .unwrap();
        assert_eq!(inbox["messages"][0]["body"], "hello");
        assert_eq!(inbox["messages"][0]["from_client"], "unknown");
    }

    #[test]
    fn enabled_encryption_errors_without_key() {
        let mut v = serde_json::json!({"body":"plain"});
        assert!(transform_fields(&mut v, "POST", "/api/v1/bus/messages", "w", None, true).is_err());
        assert_eq!(v["body"], "plain");
    }
}
