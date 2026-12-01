//! Azure as SuperCI finds it, for one subscription: Microsoft's token endpoint (a person's sign-in renewed, a control
//! plane's identity trusting its tokens), Azure Resource Manager keeping what is made as it was asked for (resource
//! groups, identities, roles, networks, machines; what is under a thing goes with it), and the retail price list. Its
//! answers have the shapes Azure's documentation gives, and its errors Azure's codes.
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use superci_core::io::{Request, Response};

pub const TENANT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
pub const SUBSCRIPTION: &str = "11111111-2222-3333-4444-555555555555";
/// The client id each identity made here is given (Azure gives each its own; one subscription here has one).
pub const CLIENT_ID: &str = "99999999-8888-7777-6666-555555555555";

#[derive(Clone, Default)]
pub struct Azure {
    /// What Resource Manager keeps, by its path (`/subscriptions/…`, lowercase as Azure compares them).
    pub kept: Arc<Mutex<BTreeMap<String, Value>>>,
    /// The resource providers this subscription may use (a new subscription has some not yet).
    pub registered: Arc<Mutex<Vec<String>>>,
    /// Sizes Azure has no room for now (`AllocationFailed` once asked for).
    pub full: Arc<Mutex<Vec<String>>>,
}

fn answer(status: u16, v: Value) -> Response { Response::new(status, "application/json", v.to_string()) }
fn error(status: u16, code: &str, message: &str) -> Response { answer(status, json!({ "error": { "code": code, "message": message } })) }

impl Azure {
    /// Each thing kept under this path part (`/virtualMachines/`), by its name.
    pub fn named(&self, part: &str) -> Vec<String> {
        self.kept.lock().unwrap().iter().filter(|(k, _)| k.contains(&part.to_lowercase()) && !k[k.find(&part.to_lowercase()).unwrap() + part.len()..].contains('/')).map(|(_, v)| v["name"].as_str().unwrap_or_default().to_string()).collect()
    }

    /// Azure's answer to `r`, if it is Azure's to answer.
    pub fn answer(&self, r: &Request) -> Option<Response> {
        let url = url::Url::parse(&r.url).ok()?;
        match url.host_str()? {
            "login.microsoftonline.com" => Some(self.token(url.path(), &String::from_utf8_lossy(&r.body))),
            "prices.azure.com" => Some(answer(200, json!({ "Items": [
                { "armSkuName": "Standard_D2ads_v7", "skuName": "D2ads v7 Spot", "productName": "Virtual Machines Dadsv7 Series", "retailPrice": 0.021 },
                { "armSkuName": "Standard_D2alds_v7", "skuName": "D2alds v7 Spot", "productName": "Virtual Machines Daldsv7 Series", "retailPrice": 0.018 },
                { "armSkuName": "Standard_D2ads_v7", "skuName": "D2ads v7", "productName": "Virtual Machines Dadsv7 Series", "retailPrice": 0.117 },
            ], "NextPageLink": null }))),
            "management.azure.com" => Some(self.arm(&r.method, url.path(), r.body.as_slice())),
            _ => None,
        }
    }

    /// Microsoft's token endpoint: a person's sign-in (a refresh token, a code) or an identity's, whose assertion is
    /// one its federated credential trusts (that issuer, that subject, Azure's audience).
    fn token(&self, path: &str, form: &str) -> Response {
        let form: BTreeMap<String, String> = url::form_urlencoded::parse(form.as_bytes()).into_owned().collect();
        let field = |k: &str| form.get(k).cloned().unwrap_or_default();
        let ok = json!({ "token_type": "Bearer", "expires_in": 3599, "access_token": format!("azure-token.{}.", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json!({ "tid": TENANT, "upn": "someone@example.com" }).to_string())) });
        if field("grant_type") != "client_credentials" { return answer(200, ok) }
        let claims: Value = field("client_assertion").split('.').nth(1).and_then(|p| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let trusted = self.kept.lock().unwrap().iter().any(|(k, v)| k.contains("/federatedidentitycredentials/") && field("client_id") == CLIENT_ID
            && v["properties"]["issuer"] == claims["iss"] && v["properties"]["subject"] == claims["sub"] && v["properties"]["audiences"][0] == claims["aud"]);
        if !path.starts_with(&format!("/{TENANT}/")) || !trusted {
            return answer(400, json!({ "error": "invalid_client", "error_description": "AADSTS700213: No matching federated identity record found for presented assertion subject." }))
        }
        answer(200, ok)
    }

    /// Resource Manager: what is put is kept (as made: `Succeeded`), read back, listed under its parent, and removed
    /// with what is under it.
    fn arm(&self, method: &str, path: &str, body: &[u8]) -> Response {
        let key = path.trim_end_matches('/').to_lowercase();
        let sub = format!("/subscriptions/{SUBSCRIPTION}");
        if key == "/subscriptions" { return answer(200, json!({ "value": [{ "subscriptionId": SUBSCRIPTION, "displayName": "Azure subscription 1", "state": "Enabled" }] })) }
        if !key.starts_with(&sub) { return error(404, "SubscriptionNotFound", "The subscription could not be found.") }
        // A resource provider, and its registration.
        if let Some(rest) = key.strip_prefix(&format!("{sub}/providers/")).filter(|r| !r.contains("/roledefinitions")) {
            let provider = rest.trim_end_matches("/register").to_string();
            let mut registered = self.registered.lock().unwrap();
            if method == "POST" && !registered.contains(&provider) { registered.push(provider.clone()) }
            return answer(200, json!({ "namespace": provider, "registrationState": if registered.contains(&provider) { "Registered" } else { "NotRegistered" } }))
        }
        let mut kept = self.kept.lock().unwrap();
        let group = key.split("/providers/").next().unwrap_or_default().to_string();
        let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default().to_string();
        match method {
            "PUT" => {
                if key.contains("/resourcegroups/") && key != group && !kept.contains_key(&group) { return error(404, "ResourceGroupNotFound", "Resource group could not be found.") }
                let mut v: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
                let vm = key.contains("/virtualmachines/");
                if vm && self.full.lock().unwrap().iter().any(|s| v["properties"]["hardwareProfile"]["vmSize"] == s.as_str()) {
                    return error(409, "AllocationFailed", "Allocation failed. We do not have sufficient capacity for the requested VM size in this region.")
                }
                let made = kept.contains_key(&key);
                v["id"] = path.into();
                v["name"] = name.into();
                v["properties"]["provisioningState"] = "Succeeded".into();
                if key.contains("/userassignedidentities/") { (v["properties"]["clientId"], v["properties"]["principalId"], v["properties"]["tenantId"]) = (CLIENT_ID.into(), "77777777-7777-7777-7777-777777777777".into(), TENANT.into()) }
                if vm { v["properties"]["timeCreated"] = "2026-01-01T00:00:00Z".into() }
                kept.insert(key, v.clone());
                answer(if made { 200 } else { 201 }, v)
            }
            "GET" => {
                if let Some(vm) = key.strip_suffix("/instanceview") {
                    return match kept.get(vm) { Some(_) => answer(200, json!({ "statuses": [{ "code": "ProvisioningState/succeeded" }, { "code": "PowerState/running" }] })), None => error(404, "ResourceNotFound", "The Resource was not found.") }
                }
                if let Some(v) = kept.get(&key) { return answer(200, v.clone()) }
                // A list: what is kept right under it.
                let under: Vec<Value> = kept.iter().filter(|(k, _)| k.strip_prefix(&format!("{key}/")).is_some_and(|r| !r.contains('/'))).map(|(_, v)| v.clone()).collect();
                if key.ends_with("/virtualmachines") && kept.contains_key(&group) { return answer(200, json!({ "value": under })) }
                error(404, if key == group { "ResourceGroupNotFound" } else { "ResourceNotFound" }, "The Resource was not found.")
            }
            "DELETE" => {
                let had = kept.keys().filter(|k| **k == key || k.starts_with(&format!("{key}/"))).cloned().collect::<Vec<_>>();
                for k in &had { kept.remove(k); }
                Response::new(if had.is_empty() { 204 } else { 200 }, "application/json", String::new())
            }
            _ => error(405, "MethodNotAllowed", "The method is not allowed."),
        }
    }
}
