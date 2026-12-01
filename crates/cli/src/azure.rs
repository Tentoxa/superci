//! Azure from the dashboard with nothing installed: you sign in with Microsoft in the browser (the Microsoft identity
//! platform's flow for local developer tools: PKCE and a redirect back to this computer), and the dashboard gets a
//! token for Azure Resource Manager with your own permissions in your subscription, renewed as it ends. With it it
//! makes what a control plane needs there through Azure's own API: a resource group of the control plane's own, in it
//! a managed identity that trusts the control plane's tokens (a federated credential: no secret is made or kept), a
//! role that lets that identity start and remove machines in that group alone, and a network for the machines in each
//! region.
use sha2::{Digest, Sha256};

use superci_core::azure::{self as core_azure, arm};
use superci_core::crypto::{b64url, random_token};
use superci_core::io::Http;

use crate::aws::{pause, Blocking};
use crate::Result;

/// The public client Microsoft's own command-line tool signs in with (`az login`): a developer tool on the same
/// computer as the browser, that may ask for Azure Resource Manager in any tenant, and be redirected back to
/// `http://localhost` on any port.
const CLIENT_ID: &str = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";
const SCOPE: &str = "https://management.azure.com/.default offline_access openid profile";
const LOGIN: &str = "https://login.microsoftonline.com";

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/// How an error starts when Microsoft says a sign-in is over (see `Session::token`).
pub const ENDED: &str = "Your Azure sign-in has ended";

/// A sign-in to Azure: its tenant and the subscription it works in, who signed in, and a token for Azure Resource
/// Manager with what renews it.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Session {
    pub tenant_id: String,
    pub subscription_id: String,
    /// Who signed in (their sign-in name), shown on the dashboard.
    pub who: String,
    token: String,
    expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    refresh_token: String,
}

impl Session {
    /// A sign-in given by name for this run, on a machine with no browser: `SUPERCI_AZURE_TOKEN` (a token for Azure
    /// Resource Manager, `az account get-access-token` gives one) and `SUPERCI_AZURE_SUBSCRIPTION`. Never kept.
    pub fn from_env() -> Option<Session> {
        let var = |n: &str| std::env::var(n).ok().filter(|v| !v.trim().is_empty());
        let (token, subscription_id) = (var("SUPERCI_AZURE_TOKEN")?, var("SUPERCI_AZURE_SUBSCRIPTION")?);
        let claims = claims(&token);
        Some(Session { tenant_id: claims["tid"].as_str().unwrap_or_default().to_string(), subscription_id, who: who(&claims), token, expires_at_ms: claims["exp"].as_u64().unwrap_or(0) * 1000, refresh_token: String::new() })
    }

    /// Whether its token ends within two minutes (it is renewed before it is used).
    pub fn due(&self) -> bool { self.expires_at_ms < now_ms() + 120_000 }

    /// A token for Azure Resource Manager, renewed when it is due. One that cannot be renewed (given by name, or
    /// Microsoft no longer renews it) says the sign-in has ended.
    pub fn token(&mut self) -> Result<String> {
        if !self.due() { return Ok(self.token.clone()) }
        if self.refresh_token.is_empty() { return Err(format!("{ENDED}. Run `superci login azure` to sign in again.")) }
        let v = token_call(&self.tenant_id, &[("grant_type", "refresh_token"), ("refresh_token", &self.refresh_token)])?;
        *self = session_from(&v, &self.subscription_id)?;
        Ok(self.token.clone())
    }

    #[cfg(test)]
    pub fn for_test(tenant_id: &str, subscription_id: &str, token: &str) -> Session {
        Session { tenant_id: tenant_id.into(), subscription_id: subscription_id.into(), who: "someone@example.com".into(), token: token.into(), expires_at_ms: u64::MAX, refresh_token: String::new() }
    }
}

/// A JWT's claims, unchecked (what Microsoft gave this computer says who it is for).
fn claims(token: &str) -> serde_json::Value {
    use base64::Engine;
    token.split('.').nth(1).and_then(|p| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p.trim_end_matches('=')).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn who(claims: &serde_json::Value) -> String { ["upn", "unique_name", "preferred_username", "name"].iter().find_map(|k| claims[*k].as_str()).unwrap_or("someone").to_string() }

/// One call to Microsoft's token endpoint for this client.
fn token_call(tenant: &str, form: &[(&str, &str)]) -> Result<serde_json::Value> {
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("client_id", CLIENT_ID), ("scope", SCOPE)]).extend_pairs(form.iter().copied()).finish();
    let r = futures::executor::block_on(Blocking::new().send(superci_core::io::Request::new("POST", &format!("{LOGIN}/{tenant}/oauth2/v2.0/token")).with_header("content-type", "application/x-www-form-urlencoded").with_body(body)))?;
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
    if v["access_token"].is_string() { return Ok(v) }
    let said = v["error_description"].as_str().unwrap_or_default().lines().next().unwrap_or_default().to_string();
    // (A refresh token Microsoft no longer takes: the sign-in is over, whatever its words.)
    if v["error"] == "invalid_grant" { return Err(format!("{ENDED} ({said}). Run `superci login azure` to sign in again.")) }
    Err(format!("Microsoft's sign-in: {} {said}", v["error"].as_str().unwrap_or(&format!("HTTP {}", r.status))))
}

/// A sign-in from Microsoft's answer: its tenant from its token, and the subscription it works in (`subscription`, or
/// the first enabled one it reaches).
fn session_from(v: &serde_json::Value, subscription: &str) -> Result<Session> {
    let token = v["access_token"].as_str().unwrap_or_default().to_string();
    let c = claims(&token);
    let mut s = Session { tenant_id: c["tid"].as_str().unwrap_or_default().to_string(), subscription_id: subscription.to_string(), who: who(&c), expires_at_ms: now_ms() + v["expires_in"].as_u64().unwrap_or(3600) * 1000,
        refresh_token: v["refresh_token"].as_str().unwrap_or_default().to_string(), token };
    if s.subscription_id.is_empty() { s.subscription_id = subscriptions(&mut s)?.into_iter().next().map(|(id, _)| id).ok_or("This Microsoft sign-in reaches no Azure subscription that is enabled. Make one in Azure's portal (Subscriptions), then sign in again.")? }
    Ok(s)
}

/// A sign-in on its way: sent to Microsoft's page, waiting for its redirect back.
pub struct Pending { verifier: String, pub state: String, redirect: String }

/// Microsoft's sign-in page for this dashboard; it redirects back to `redirect` (http://localhost:<port>/, the only
/// address of this computer's this client may be sent back to).
pub fn authorize(redirect: &str) -> (String, Pending) {
    let verifier = random_token(48);
    let state = random_token(16);
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    let query = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("client_id", CLIENT_ID), ("response_type", "code"), ("redirect_uri", redirect), ("scope", SCOPE),
        ("state", state.as_str()), ("code_challenge", challenge.as_str()), ("code_challenge_method", "S256"), ("prompt", "select_account")]).finish();
    (format!("{LOGIN}/organizations/oauth2/v2.0/authorize?{query}"), Pending { verifier, state, redirect: redirect.to_string() })
}

/// The sign-in, from the code Microsoft's page sent back.
pub fn exchange(p: Pending, code: &str) -> Result<Session> {
    let v = token_call("organizations", &[("grant_type", "authorization_code"), ("code", code), ("redirect_uri", &p.redirect), ("code_verifier", &p.verifier)])?;
    // (A token of the tenant the person chose: renewed there.)
    session_from(&v, "")
}

/// The subscriptions a sign-in reaches that are enabled, by id, with their names.
pub fn subscriptions(s: &mut Session) -> Result<Vec<(String, String)>> {
    let token = s.token()?;
    let v = call(&token, "GET", "/subscriptions?api-version=2022-12-01", None)?;
    Ok(v["value"].as_array().into_iter().flatten().filter(|s| s["state"] == "Enabled").filter_map(|s| Some((s["subscriptionId"].as_str()?.to_string(), s["displayName"].as_str().unwrap_or_default().to_string()))).collect())
}

fn call(token: &str, method: &str, path: &str, body: Option<&serde_json::Value>) -> Result<serde_json::Value> { futures::executor::block_on(arm(&Blocking::new(), token, method, path, body)) }

/// A GUID made from a name (the same name, the same GUID): what Azure names a role and its assignment by.
pub fn guid(name: &str) -> String {
    let h = superci_core::crypto::sha256_hex(name.as_bytes());
    format!("{}-{}-5{}-{}{}-{}", &h[..8], &h[8..12], &h[13..16], ["8", "9", "a", "b"][usize::from_str_radix(&h[16..17], 16).unwrap_or(0) % 4], &h[17..20], &h[20..32])
}

/// What the control plane's identity may do, in its resource group alone: start, read and remove machines, with the
/// disk, the network interface and the public address each is made with, in the networks made there for them.
pub const ROLE_ACTIONS: [&str; 18] = [
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.Compute/virtualMachines/read", "Microsoft.Compute/virtualMachines/write", "Microsoft.Compute/virtualMachines/delete", "Microsoft.Compute/virtualMachines/instanceView/read",
    "Microsoft.Compute/disks/read", "Microsoft.Compute/disks/write", "Microsoft.Compute/disks/delete",
    "Microsoft.Network/networkInterfaces/read", "Microsoft.Network/networkInterfaces/write", "Microsoft.Network/networkInterfaces/delete", "Microsoft.Network/networkInterfaces/join/action",
    "Microsoft.Network/publicIPAddresses/read", "Microsoft.Network/publicIPAddresses/write", "Microsoft.Network/publicIPAddresses/delete", "Microsoft.Network/publicIPAddresses/join/action",
    "Microsoft.Network/virtualNetworks/read", "Microsoft.Network/virtualNetworks/subnets/join/action",
];

fn group_path(subscription: &str, plane_id: &str) -> String { format!("/subscriptions/{subscription}/resourceGroups/{}", core_azure::group_name(plane_id)) }
fn role_path(subscription: &str, plane_id: &str) -> String { format!("/subscriptions/{subscription}/providers/Microsoft.Authorization/roleDefinitions/{}", guid(&format!("superci-role-{plane_id}"))) }

/// What connecting made: the identity the control plane is given tokens for, and the key its machines are made with.
pub struct Connected { pub client_id: String, pub tenant_id: String }

/// Makes what a control plane needs in the sign-in's subscription (safe to repeat): its resource group (in the first
/// region), its identity trusting tokens from `plane_url` for `plane:<id>`, its role in that group, and a network in
/// each region. Before anything else, that Azure lets this subscription make things in each region.
pub fn connect_runners(s: &mut Session, plane_url: &str, plane_id: &str, regions: &[String]) -> Result<Connected> {
    let token = s.token()?;
    let sub = s.subscription_id.clone();
    let group = group_path(&sub, plane_id);
    let first = regions.first().ok_or("no region")?;
    for (provider, why) in [("Microsoft.Compute", "machines"), ("Microsoft.Network", "their networks"), ("Microsoft.ManagedIdentity", "the control plane's identity")] { register(&token, &sub, provider).map_err(|e| format!("Azure would not let this subscription use {why} ({provider}): {e}"))? }
    call(&token, "PUT", &format!("{group}?api-version=2021-04-01"), Some(&serde_json::json!({ "location": first, "tags": { "superci-plane": plane_id } })))?;
    let identity = format!("{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{}", core_azure::IDENTITY);
    let made = call(&token, "PUT", &format!("{identity}?api-version=2023-01-31"), Some(&serde_json::json!({ "location": first, "tags": { "superci-plane": plane_id } })))?;
    let (client_id, principal_id, tenant_id) = (made["properties"]["clientId"].as_str().unwrap_or_default().to_string(), made["properties"]["principalId"].as_str().unwrap_or_default().to_string(), made["properties"]["tenantId"].as_str().unwrap_or_default().to_string());
    call(&token, "PUT", &format!("{identity}/federatedIdentityCredentials/superci-plane?api-version=2023-01-31"),
        Some(&serde_json::json!({ "properties": { "issuer": plane_url, "subject": format!("plane:{plane_id}"), "audiences": [core_azure::AUDIENCE] } })))?;
    let role = role_path(&sub, plane_id);
    call(&token, "PUT", &format!("{role}?api-version=2022-04-01"), Some(&serde_json::json!({ "properties": { "roleName": format!("SuperCI machines {plane_id}"), "type": "CustomRole",
        "description": "Start, read and remove a SuperCI control plane's machines, in its resource group alone.", "permissions": [{ "actions": ROLE_ACTIONS, "notActions": [] }], "assignableScopes": [group] } })))?;
    // (A new identity, and a new role, take a moment to be seen everywhere in Azure: asked again for a minute.)
    let assignment = format!("{group}/providers/Microsoft.Authorization/roleAssignments/{}?api-version=2022-04-01", guid(&format!("superci-assignment-{plane_id}")));
    let body = serde_json::json!({ "properties": { "roleDefinitionId": role, "principalId": principal_id, "principalType": "ServicePrincipal" } });
    let mut tries = 0;
    loop {
        match call(&token, "PUT", &assignment, Some(&body)) {
            Ok(_) => break,
            Err(e) if e.starts_with("RoleAssignmentExists") => break,
            Err(e) if tries < 12 && ["PrincipalNotFound", "RoleDefinitionDoesNotExist"].iter().any(|c| e.starts_with(c)) => { tries += 1; pause(5000) }
            Err(e) => return Err(e),
        }
    }
    for region in regions { make_network(&token, &sub, plane_id, region)? }
    Ok(Connected { client_id, tenant_id })
}

/// Asks Azure to let the subscription use a kind of resource (a new subscription has some not yet), and waits for it.
fn register(token: &str, sub: &str, provider: &str) -> Result<()> {
    let path = format!("/subscriptions/{sub}/providers/{provider}");
    if call(token, "GET", &format!("{path}?api-version=2021-04-01"), None)?["registrationState"] == "Registered" { return Ok(()) }
    call(token, "POST", &format!("{path}/register?api-version=2021-04-01"), None)?;
    for _ in 0..60 {
        if call(token, "GET", &format!("{path}?api-version=2021-04-01"), None)?["registrationState"] == "Registered" { return Ok(()) }
        pause(5000)
    }
    Err("it is still being turned on: try again in a few minutes".into())
}

/// The network of a control plane's machines in a region (see `core_azure::network_name`): its security group lets
/// no machine reach another (and nothing outside reaches any: Azure lets nothing in unless told), and the subnet's
/// machines leave by their own public addresses.
fn make_network(token: &str, sub: &str, plane_id: &str, region: &str) -> Result<()> {
    let group = group_path(sub, plane_id);
    let name = core_azure::network_name(region);
    let nsg = format!("{group}/providers/Microsoft.Network/networkSecurityGroups/{name}");
    let said = |e: String| if e.starts_with("RequestDisallowedByAzure") { format!("Azure does not let this subscription use {region} ({e}): choose another region") } else { e };
    call(token, "PUT", &format!("{nsg}?api-version=2024-05-01"), Some(&serde_json::json!({ "location": region, "tags": { "superci-plane": plane_id }, "properties": { "securityRules": [{ "name": "no-machine-to-machine",
        "properties": { "priority": 4000, "direction": "Inbound", "access": "Deny", "protocol": "*", "sourceAddressPrefix": "VirtualNetwork", "sourcePortRange": "*", "destinationAddressPrefix": "*", "destinationPortRange": "*" } }] } }))).map_err(said)?;
    wait_made(token, &format!("{nsg}?api-version=2024-05-01"))?;
    let vnet = format!("{group}/providers/Microsoft.Network/virtualNetworks/{name}?api-version=2024-05-01");
    call(token, "PUT", &vnet, Some(&serde_json::json!({ "location": region, "tags": { "superci-plane": plane_id }, "properties": { "addressSpace": { "addressPrefixes": ["10.80.0.0/16"] },
        "subnets": [{ "name": core_azure::SUBNET, "properties": { "addressPrefix": "10.80.0.0/20", "networkSecurityGroup": { "id": nsg } } }] } }))).map_err(said)?;
    wait_made(token, &vnet)
}

/// Waits until what was asked for is made (Azure makes a network's parts after it has answered).
fn wait_made(token: &str, path: &str) -> Result<()> {
    for _ in 0..60 {
        let v = call(token, "GET", path, None)?;
        match v["properties"]["provisioningState"].as_str() { Some("Succeeded") => return Ok(()), Some("Failed") => return Err(format!("Azure could not make {}", v["name"].as_str().unwrap_or(path))), _ => pause(2000) }
    }
    Err(format!("Azure was still making {path}"))
}

/// Removes everything a control plane has in the subscription: its machines and networks and its identity (its
/// resource group, whole: Azure removes it in a few minutes, after this has returned), and its role. Safe to repeat.
pub fn disconnect_runners(s: &mut Session, plane_id: &str) -> Result<()> {
    let token = s.token()?;
    let sub = s.subscription_id.clone();
    let group = group_path(&sub, plane_id);
    let gone = |r: Result<serde_json::Value>| match r { Ok(_) => Ok(()), Err(e) if core_azure::gone(&e) || e.starts_with("RoleAssignmentNotFound") || e.starts_with("RoleDefinitionDoesNotExist") => Ok(()), Err(e) => Err(e) };
    gone(call(&token, "DELETE", &format!("{group}/providers/Microsoft.Authorization/roleAssignments/{}?api-version=2022-04-01", guid(&format!("superci-assignment-{plane_id}"))), None))?;
    gone(call(&token, "DELETE", &format!("{group}?api-version=2021-04-01"), None))?;
    gone(call(&token, "DELETE", &format!("{}?api-version=2022-04-01", role_path(&sub, plane_id)), None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guid_is_made_from_its_name_alone_and_reads_as_one() {
        let g = guid("superci-role-abc");
        assert_eq!((g.len(), g.matches('-').count(), &g[14..15], g == guid("superci-role-abc"), g == guid("superci-role-abd")), (36, 4, "5", true, false));
        assert!(["8", "9", "a", "b"].contains(&&g[19..20]), "{g}");
    }

    #[test]
    fn a_sign_in_page_asks_for_azure_with_pkce_and_comes_back_here() {
        let (link, pending) = authorize("http://localhost:4321");
        let q: std::collections::HashMap<String, String> = url::Url::parse(&link).unwrap().query_pairs().into_owned().collect();
        assert_eq!((q["client_id"].as_str(), q["redirect_uri"].as_str(), q["code_challenge_method"].as_str(), q["state"].as_str()), (CLIENT_ID, "http://localhost:4321", "S256", pending.state.as_str()));
        assert_eq!(q["code_challenge"], b64url(&Sha256::digest(pending.verifier.as_bytes())));
        assert!(q["scope"].contains("https://management.azure.com/.default") && q["scope"].contains("offline_access"));
    }

    #[test]
    fn a_token_given_by_name_is_used_until_it_ends_and_then_said_to_have_ended() {
        let mut s = Session::for_test("t", "s", "tok");
        assert_eq!(s.token().unwrap(), "tok");
        s.expires_at_ms = 0;
        assert!(s.token().unwrap_err().starts_with(ENDED));
    }

    /// A real subscription, with `az login` done: what connecting makes, a machine started by the control plane's own
    /// identity's role, and everything removed again. (`cargo test -p superci live_azure -- --ignored`.)
    #[test]
    #[ignore]
    fn live_azure_connect_and_disconnect() {
        let token = std::process::Command::new("az").args(["account", "get-access-token", "--resource", "https://management.azure.com/", "--query", "accessToken", "-o", "tsv"]).output().unwrap();
        let sub = std::process::Command::new("az").args(["account", "show", "--query", "id", "-o", "tsv"]).output().unwrap();
        let mut s = Session::for_test("", String::from_utf8_lossy(&sub.stdout).trim(), String::from_utf8_lossy(&token.stdout).trim());
        let plane = "livetest0001";
        let c = connect_runners(&mut s, "https://superci-live.example.com", plane, &["swedencentral".to_string()]).unwrap();
        assert_eq!(c.client_id.len(), 36);
        disconnect_runners(&mut s, plane).unwrap();
    }
}
