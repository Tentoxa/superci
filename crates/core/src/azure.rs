//! Azure for a control plane without an SDK or stored secrets: the control plane is an OpenID Connect identity
//! provider, a managed identity in the user's subscription trusts its tokens (a federated credential, made by the
//! dashboard), Microsoft Entra gives a short-lived token for one, and Azure Resource Manager's REST API is called
//! with that. Each job gets a virtual machine of its own, a spot one (Azure can take it back) or an on-demand one,
//! made with one request and removed with one: its disk, network interface and public address go with it.
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::io::{done, Clock, Http, Request, Result, Timer, Work};
use crate::spec::Spec;

/// What Microsoft Entra takes as the audience of a token it exchanges (a federated credential names it).
pub const AUDIENCE: &str = "api://AzureADTokenExchange";

const ARM: &str = "https://management.azure.com";
/// The versions of Azure's APIs asked: virtual machines, and the network a machine's request makes inside it.
const COMPUTE: &str = "2024-11-01";
const NETWORK: &str = "2024-05-01";

/// A token for Azure Resource Manager, and until when it is good (ms).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Token { pub access_token: String, pub expires_at_ms: u64 }

/// A token for the managed identity `client_id` of `tenant`, for one the control plane signed (`assertion`: RS256, its
/// issuer and subject as the identity's federated credential has them, its audience `AUDIENCE`).
pub async fn token(http: &dyn Http, tenant: &str, client_id: &str, assertion: &str, now_ms: u64) -> Result<Token> {
    let form = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([("client_id", client_id), ("scope", "https://management.azure.com/.default"), ("grant_type", "client_credentials"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"), ("client_assertion", assertion)]).finish();
    let r = http.send(Request::new("POST", &format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")).with_header("content-type", "application/x-www-form-urlencoded").with_body(form)).await?;
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
    match v["access_token"].as_str().filter(|_| done(r.status)) {
        Some(t) => Ok(Token { access_token: t.to_string(), expires_at_ms: now_ms + v["expires_in"].as_u64().unwrap_or(600) * 1000 }),
        // (Entra's description goes on with a trace id and a time on further lines: its first says what is wrong.)
        None => Err(format!("{}: {}", v["error"].as_str().unwrap_or(&format!("HTTP {}", r.status)), v["error_description"].as_str().unwrap_or_default().lines().next().unwrap_or_default().chars().take(300).collect::<String>())),
    }
}

/// One call to Azure Resource Manager (`path` from the subscription on, with its API version): its answer when Azure
/// did it, else what Azure said (`Code: message`, see `said`).
pub async fn arm(http: &dyn Http, token: &str, method: &str, path: &str, body: Option<&serde_json::Value>) -> Result<serde_json::Value> {
    let mut request = Request::new(method, &format!("{ARM}{path}")).with_header("authorization", &format!("Bearer {token}"));
    if let Some(b) = body { request = request.with_header("content-type", "application/json").with_body(b.to_string()) }
    let r = http.send(request).await?;
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
    if done(r.status) { Ok(v) } else { Err(said(&v["error"], r.status)) }
}

/// An error of Azure's as `Code: message`. A refusal for the subscription's limits comes as `OperationNotAllowed`
/// with the limit in its words: said as `QuotaExceeded`, so that it is known from what else is not allowed.
fn said(error: &serde_json::Value, status: u16) -> String {
    let message: String = error["message"].as_str().unwrap_or_default().chars().take(400).collect();
    let code = match error["code"].as_str() {
        Some("OperationNotAllowed") if message.contains("quota") => "QuotaExceeded".to_string(),
        Some(code) => code.to_string(),
        None => format!("HTTP {status}"),
    };
    format!("{code}: {message}")
}

/// Whether what a call was told is that the thing asked about is not there.
pub fn gone(e: &str) -> bool { ["ResourceNotFound", "NotFound", "ResourceGroupNotFound", "HTTP 404"].iter().any(|c| e.starts_with(c)) }

/// Whether a machine was refused for want of room: Azure has none of that size there now (for a spot machine or at
/// all), does not offer the size there, or the subscription's limits are reached. The next size, or the next region,
/// may have it.
pub fn out_of_room(e: &str) -> bool {
    ["SkuNotAvailable", "RequestDisallowedByAzure", "AllocationFailed", "ZonalAllocationFailed", "OverconstrainedAllocationRequest", "OverconstrainedZonalAllocationRequest", "QuotaExceeded"].iter().any(|c| e.starts_with(c)) || unoffered(e)
}

/// Whether a refusal was for the subscription's limits (its vCPUs of a family, of a region, or of spot machines).
pub fn at_limit(e: &str) -> bool { e.starts_with("QuotaExceeded") }

/// Whether a refusal holds for every size in its region: a limit of the region's vCPUs in all, or of its spot vCPUs
/// (not of one family of sizes), or a region Azure takes no new machines of this subscription's in ("not accepting new
/// customers"). No other size is worth asking for there.
pub fn region_full(e: &str) -> bool { (at_limit(e) && (e.contains("LowPriorityCores") || e.contains("Total Regional Cores"))) || e.starts_with("RequestDisallowedByAzure") }

/// Whether Azure said it has no such size (in that region, or for this subscription): not asked again for a day.
pub fn unoffered(e: &str) -> bool { e.starts_with("InvalidParameter") && e.contains("vmSize") }

/// Azure's word for a refusal (`SkuNotAvailable` of `SkuNotAvailable: The requested VM size…`).
pub fn word(e: &str) -> &str { e.split(':').next().unwrap_or(e) }

/// Where to ask Azure for more vCPUs in a subscription.
pub const QUOTAS_LINK: &str = "https://portal.azure.com/#view/Microsoft_Azure_Capacity/QuotaMenuBlade/~/myQuotas";

/// The resource group that holds everything SuperCI makes in a subscription for one control plane: its identity, its
/// machines' networks and the machines themselves. Removed whole when its runners are.
pub fn group_name(plane_id: &str) -> String { format!("superci-{plane_id}") }

/// The managed identity a control plane's tokens are exchanged for, in its resource group.
pub const IDENTITY: &str = "superci-plane";

/// The network of a control plane's machines in a region, in its resource group: a virtual network with one subnet,
/// whose security group lets nothing in. Made by the dashboard; a machine's request names its subnet.
pub fn network_name(region: &str) -> String { format!("superci-{region}") }
pub const SUBNET: &str = "machines";

fn group_path(subscription: &str, group: &str) -> String { format!("/subscriptions/{subscription}/resourceGroups/{group}") }

fn machine_path(subscription: &str, group: &str, name: &str) -> String { format!("{}/providers/Microsoft.Compute/virtualMachines/{name}", group_path(subscription, group)) }

/// The families of machine sizes jobs run on, each with a disk of its own that the job's disk is put on (it costs
/// nothing more, it is the fastest disk the size has, and nothing of a job outlives its machine): how its sizes are
/// named (`N`: the CPUs), its memory for each CPU (GiB), whether it is arm64, its own disk for each CPU (GiB), where on
/// it Azure puts an operating system's disk, and its largest size. AMD's and Intel's of the seventh, sixth and fifth
/// generation, Azure's own arm64 (Cobalt) and Ampere's; the newest first. A spot machine is asked for at the least
/// costly first, whatever its family (see `plane`); an on-demand one in this order.
const FAMILIES: [(&str, u32, bool, f64, &str, u32); 22] = [
    ("Standard_DNalds_v7", 2, false, 55.0, "NvmeDisk", 96), ("Standard_DNlds_v7", 2, false, 55.0, "NvmeDisk", 96), ("Standard_DNalds_v6", 2, false, 55.0, "NvmeDisk", 96), ("Standard_DNlds_v6", 2, false, 55.0, "NvmeDisk", 96), ("Standard_DNlds_v5", 2, false, 37.5, "ResourceDisk", 96),
    ("Standard_DNads_v7", 4, false, 55.0, "NvmeDisk", 96), ("Standard_DNds_v7", 4, false, 55.0, "NvmeDisk", 96), ("Standard_DNads_v6", 4, false, 55.0, "NvmeDisk", 96), ("Standard_DNds_v6", 4, false, 55.0, "NvmeDisk", 96), ("Standard_DNads_v5", 4, false, 37.5, "ResourceDisk", 96),
    ("Standard_ENads_v7", 8, false, 55.0, "NvmeDisk", 96), ("Standard_ENds_v7", 8, false, 55.0, "NvmeDisk", 96), ("Standard_ENads_v6", 8, false, 55.0, "NvmeDisk", 96), ("Standard_ENads_v5", 8, false, 37.5, "ResourceDisk", 96),
    ("Standard_DNplds_v7", 2, true, 55.0, "NvmeDisk", 96), ("Standard_DNplds_v6", 2, true, 55.0, "NvmeDisk", 96),
    ("Standard_DNpds_v7", 4, true, 55.0, "NvmeDisk", 96), ("Standard_DNpds_v6", 4, true, 55.0, "NvmeDisk", 96), ("Standard_DNpds_v5", 4, true, 37.5, "ResourceDisk", 64),
    ("Standard_ENpds_v7", 8, true, 55.0, "NvmeDisk", 96), ("Standard_ENpds_v6", 8, true, 55.0, "NvmeDisk", 96), ("Standard_ENpds_v5", 8, true, 37.5, "ResourceDisk", 32),
];

/// The CPUs a family's sizes have, up to its largest.
const CPUS: [u32; 8] = [2, 4, 8, 16, 32, 48, 64, 96];

/// A machine size: its name at Azure (`Standard_D4ads_v6`), its CPUs and memory (GiB), and its own disk that an
/// operating system's disk can be on (GiB), with where on it Azure puts one. A size with several such disks gives one
/// of them (440 GiB up to 48 CPUs, 880 above).
#[derive(Clone, Debug, PartialEq)]
pub struct MachineSize { pub name: String, pub cpus: u32, pub ram_gb: u32, pub own_disk_gb: u32, pub placement: &'static str }

/// The sizes for a machine, best first (the next when one has no room): in each family with enough memory for each
/// CPU, the smallest size with the CPUs and the memory asked for; the fewest CPUs first, then the least memory. A
/// memory family (8 GiB a CPU) only where no other gives the memory with as few CPUs: it costs half as much again.
pub fn sizes(s: &Spec) -> Vec<MachineSize> {
    let arm = s.arch() == "arm64";
    let cpu = s.cpu.unwrap_or(4);
    let ram = s.ram().unwrap_or(8);
    let fits: Vec<(u32, MachineSize)> = FAMILIES.iter().filter(|f| f.2 == arm).filter_map(|(name, per_cpu, _, disk_per_cpu, placement, largest)| {
        let cpus = CPUS.iter().copied().find(|c| c <= largest && *c >= cpu && c * per_cpu >= ram)?;
        let whole = (disk_per_cpu * cpus as f64) as u32;
        let own_disk_gb = if *placement == "NvmeDisk" { whole.min(if cpus > 48 { 880 } else { 440 }) } else { whole };
        Some((*per_cpu, MachineSize { name: name.replacen('N', &cpus.to_string(), 1), cpus, ram_gb: cpus * per_cpu, own_disk_gb, placement }))
    }).collect();
    let without = |cpus: u32| fits.iter().any(|(per_cpu, size)| size.cpus == cpus && *per_cpu < 8);
    let mut out: Vec<&(u32, MachineSize)> = fits.iter().filter(|(per_cpu, size)| *per_cpu < 8 || !without(size.cpus)).collect();
    out.sort_by_key(|(per_cpu, size)| (size.cpus, *per_cpu));
    out.into_iter().map(|(_, size)| size.clone()).collect()
}

/// The image a machine boots: Canonical's own Ubuntu, as Azure's marketplace has it (`ubuntu`: `ubuntu24` or
/// `ubuntu26`, see `Spec::ubuntu`), for x64 or arm64. GitHub's runner and Docker are put on it as it starts (see
/// `PREPARE`).
fn image(ubuntu: &str, arm: bool) -> serde_json::Value {
    let offer = if ubuntu == "ubuntu26" { "ubuntu-26_04-lts" } else { "ubuntu-24_04-lts" };
    serde_json::json!({ "publisher": "Canonical", "offer": offer, "sku": if arm { "server-arm64" } else { "server" }, "version": "latest" })
}

/// One machine asked for: where, what, and what it runs.
pub struct Launch<'a> {
    pub subscription: &'a str,
    pub group: &'a str,
    pub region: &'a str,
    /// What the machine is called in Azure (see `machine_name`): its id here.
    pub name: &'a str,
    /// The sizes to ask for, best first; and those not to ask for now, by name (they had no room a moment ago).
    pub sizes: &'a [MachineSize],
    pub skip: &'a [String],
    /// Its Ubuntu (`ubuntu24`, `ubuntu26`) and whether it is arm64.
    pub ubuntu: &'a str,
    pub arm: bool,
    /// Its start-up script (see `runner_user_data`).
    pub user_data: &'a str,
    pub disk_gb: u32,
    pub tags: &'a [(String, String)],
    /// Spot (cheaper; Azure can take it back) or on-demand.
    pub spot: bool,
    /// A public key nobody has the other half of (the connection's, see `plane::AzureConnection`): Azure makes no
    /// Linux machine without a way in, and nothing reaches these.
    pub ssh_key: &'a str,
    pub clock: &'a dyn Clock,
    pub timer: &'a dyn Timer,
    /// When no further size is asked for (ms): a runtime answers one request only so long, and the rest is left for
    /// the job's next try.
    pub until_ms: u64,
}

/// A machine Azure started: its name (its id here), its size, and whether its disk is on the machine's own.
#[derive(Debug, PartialEq)]
pub struct Started { pub id: String, pub size: MachineSize, pub own_disk: bool }

/// What a launch was told on the way to its machine (or to none): each size Azure had no room for, with its word
/// for it; and every request, in order, with what Azure said ("started", or its word for no) and how long it took (ms).
#[derive(Default, Debug)]
pub struct Told { pub refused: Vec<(String, String)>, pub asked: Vec<(String, String, u64)> }

/// How many sizes one launch asks for.
pub const MAX_TRIES: usize = 6;

/// What a machine is called in Azure: its job and a few letters of its own (a job's second machine, after one that
/// never began it, cannot take the name of the first while Azure is still removing that).
pub fn machine_name(job: &str, random: &str) -> String { format!("superci-{job}-{}", random.chars().filter(char::is_ascii_alphanumeric).take(6).collect::<String>().to_ascii_lowercase()) }

/// The request for a machine of one size. Its disk on the size's own when that is large enough (nothing is billed
/// for it, and it is the fastest the size has), else a managed one (premium SSD); everything made with the machine
/// is removed with it.
fn machine_body(l: &Launch<'_>, name: &str, size: &MachineSize) -> serde_json::Value {
    let os_disk = if size.own_disk_gb >= l.disk_gb {
        serde_json::json!({ "createOption": "FromImage", "caching": "ReadOnly", "diskSizeGB": l.disk_gb, "deleteOption": "Delete", "diffDiskSettings": { "option": "Local", "placement": size.placement } })
    } else {
        serde_json::json!({ "createOption": "FromImage", "caching": "ReadWrite", "diskSizeGB": l.disk_gb, "deleteOption": "Delete", "managedDisk": { "storageAccountType": "Premium_LRS" } })
    };
    let subnet = format!("{}/providers/Microsoft.Network/virtualNetworks/{}/subnets/{SUBNET}", group_path(l.subscription, l.group), network_name(l.region));
    let mut properties = serde_json::json!({
        "hardwareProfile": { "vmSize": size.name },
        "storageProfile": { "imageReference": image(l.ubuntu, l.arm), "osDisk": os_disk },
        "osProfile": { "computerName": name, "adminUsername": "runner", "customData": crate::crypto::b64(l.user_data.as_bytes()),
            "linuxConfiguration": { "disablePasswordAuthentication": true, "ssh": { "publicKeys": [{ "path": "/home/runner/.ssh/authorized_keys", "keyData": l.ssh_key }] } } },
        "securityProfile": { "securityType": "TrustedLaunch", "uefiSettings": { "secureBootEnabled": true, "vTpmEnabled": true } },
        "networkProfile": { "networkApiVersion": NETWORK, "networkInterfaceConfigurations": [{ "name": name, "properties": { "primary": true, "deleteOption": "Delete",
            "ipConfigurations": [{ "name": "ip", "properties": { "primary": true, "subnet": { "id": subnet },
                "publicIPAddressConfiguration": { "name": name, "sku": { "name": "Standard" }, "properties": { "deleteOption": "Delete", "publicIPAllocationMethod": "Static" } } } }] } }] },
        "diagnosticsProfile": { "bootDiagnostics": { "enabled": true } },
    });
    // A spot machine at whatever spot costs now (never more than on-demand), removed whole when Azure takes it back.
    if l.spot { (properties["priority"], properties["evictionPolicy"], properties["billingProfile"]) = ("Spot".into(), "Delete".into(), serde_json::json!({ "maxPrice": -1 })) }
    serde_json::json!({ "location": l.region, "tags": l.tags.iter().cloned().collect::<HashMap<String, String>>(), "properties": properties })
}

/// How a machine stands: on its way, up, failed (with why, as `Code: message`), or not there.
#[derive(Debug, PartialEq)]
pub enum Standing { Coming, Up, Failed(String), Gone }

/// How a machine stands now. Azure takes a request for one before it has found it a place: one it finds none for
/// fails a few seconds on, and is then left as a failed machine, to be removed.
pub async fn standing(http: &dyn Http, token: &str, subscription: &str, group: &str, name: &str) -> Result<Standing> {
    let view = match arm(http, token, "GET", &format!("{}/instanceView?api-version={COMPUTE}", machine_path(subscription, group, name)), None).await {
        Ok(view) => view,
        Err(e) if gone(&e) => return Ok(Standing::Gone),
        Err(e) => return Err(e),
    };
    let statuses: Vec<(&str, &str)> = view["statuses"].as_array().into_iter().flatten().filter_map(|s| Some((s["code"].as_str()?, s["message"].as_str().unwrap_or_default()))).collect();
    if let Some((code, message)) = statuses.iter().find_map(|(code, message)| Some((code.strip_prefix("ProvisioningState/failed")?.trim_start_matches('/'), message))) {
        return Ok(Standing::Failed(said(&serde_json::json!({ "code": if code.is_empty() { "ProvisioningFailed" } else { code }, "message": message }), 0)))
    }
    Ok(if statuses.iter().any(|(code, _)| *code == "PowerState/running" || *code == "ProvisioningState/succeeded") { Standing::Up } else { Standing::Coming })
}

/// How long a launch looks at a machine Azure took the request for, to see whether Azure finds it a place: so many
/// looks, so far apart (ms). One still on its way after that is taken as started (a sweep looks again).
const LOOKS: (usize, u64) = (4, 1500);

/// One machine of the first size Azure has room for: asked for one size after another (`MAX_TRIES` at most, and none
/// after `until_ms`), each looked at until Azure has found it a place or said it has none. A machine Azure found none
/// for is removed; the next is asked for under a name of its own (`<name>-1`, …): Azure removes one after it has
/// answered, and the name is not free until then.
pub async fn start(http: &dyn Http, token: &str, l: &Launch<'_>, told: &mut Told) -> Result<Started> {
    let mut last = Err(format!("SkuNotAvailable: Azure has no machine size for it in {}", l.region));
    let mut each = l.sizes.iter().filter(|s| !l.skip.contains(&s.name)).take(MAX_TRIES).enumerate();
    loop {
        let Some((n, size)) = each.next() else { return last };
        let began = l.clock.now_ms();
        if n > 0 && !crate::io::before(began, l.until_ms) { return last }
        let name = if n == 0 { l.name.to_string() } else { format!("{}-{n}", l.name) };
        let path = machine_path(l.subscription, l.group, &name);
        let mut made = arm(http, token, "PUT", &format!("{path}?api-version={COMPUTE}"), Some(&machine_body(l, &name, size))).await.map(|_| ());
        if made.is_ok() {
            let mut looks = 0..LOOKS.0;
            made = loop {
                match standing(http, token, l.subscription, l.group, &name).await {
                    Ok(Standing::Failed(why)) => break Err(why),
                    Ok(Standing::Up) => break Ok(()),
                    // (Not there, or Azure not saying: taken as on its way, and looked at again by a sweep.)
                    _ => {}
                }
                if looks.next().is_none() { break Ok(()) }
                l.timer.pause(LOOKS.1).await;
            };
            // (What Azure left of one it found no place for goes before the next is asked for under its name.)
            if made.is_err() { let _ = delete(http, token, l.subscription, l.group, &name).await; }
        }
        told.asked.push((size.name.clone(), made.as_ref().err().map_or("started", |e| word(e)).to_string(), l.clock.now_ms().saturating_sub(began)));
        match made {
            Ok(()) => return Ok(Started { id: name, size: size.clone(), own_disk: size.own_disk_gb >= l.disk_gb }),
            Err(e) if out_of_room(&e) => {
                told.refused.push((size.name.clone(), word(&e).to_string()));
                if region_full(&e) { return Err(e) }
                last = Err(e);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Removes a machine, with its disk, its network interface and its address (each made to go with it). One that is
/// no longer there is removed.
pub async fn delete(http: &dyn Http, token: &str, subscription: &str, group: &str, name: &str) -> Result<()> {
    match arm(http, token, "DELETE", &format!("{}?forceDeletion=true&api-version={COMPUTE}", machine_path(subscription, group, name)), None).await {
        Ok(_) => Ok(()),
        Err(e) if gone(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

/// A machine as Azure lists it: its name, the job and control plane its tags say, and when it was made (ms).
#[derive(Debug, PartialEq)]
pub struct Listed { pub name: String, pub plane: String, pub job: String, pub made_ms: u64 }

/// The machines in a control plane's resource group (the first thousand: Azure's page).
pub async fn machines(http: &dyn Http, token: &str, subscription: &str, group: &str) -> Result<Vec<Listed>> {
    let listed = arm(http, token, "GET", &format!("{}/providers/Microsoft.Compute/virtualMachines?api-version={COMPUTE}", group_path(subscription, group)), None).await?;
    Ok(listed["value"].as_array().into_iter().flatten().filter_map(|m| Some(Listed { name: m["name"].as_str()?.to_string(),
        plane: m["tags"]["superci-plane"].as_str().unwrap_or_default().to_string(), job: m["tags"]["superci-job"].as_str().unwrap_or_default().to_string(),
        made_ms: m["properties"]["timeCreated"].as_str().and_then(crate::aws::parse_iso_ms).unwrap_or(0) })).collect())
}

/// Whether the control plane's resource group is there and its identity may read it: what connecting checks.
pub async fn group_there(http: &dyn Http, token: &str, subscription: &str, group: &str) -> Result<()> {
    arm(http, token, "GET", &format!("{}?api-version=2021-04-01", group_path(subscription, group)), None).await.map(|_| ())
}

/// What each of these sizes costs an hour in a region now (USD, Linux), as a spot machine or on-demand: from Azure's
/// public price list (it takes no sign-in). A size it does not list is left out.
pub async fn prices(http: &dyn Http, region: &str, sizes: &[String], spot: bool) -> Result<HashMap<String, f64>> {
    if sizes.is_empty() { return Ok(HashMap::new()) }
    let named = sizes.iter().map(|s| format!("armSkuName eq '{s}'")).collect::<Vec<_>>().join(" or ");
    let filter = format!("serviceName eq 'Virtual Machines' and priceType eq 'Consumption' and armRegionName eq '{region}' and ({named})");
    let url = format!("https://prices.azure.com/api/retail/prices?api-version=2023-01-01-preview&{}", url::form_urlencoded::Serializer::new(String::new()).append_pair("$filter", &filter).finish());
    let r = http.send(Request::new("GET", &url)).await?;
    if !done(r.status) { return Err(format!("Azure's price list: HTTP {}", r.status)) }
    let v: serde_json::Value = serde_json::from_slice(&r.body).map_err(|e| format!("Azure's price list: {e}"))?;
    let mut out = HashMap::new();
    for item in v["Items"].as_array().into_iter().flatten() {
        let (Some(size), Some(sku), Some(usd)) = (item["armSkuName"].as_str(), item["skuName"].as_str(), item["retailPrice"].as_f64()) else { continue };
        // (Linux's: Windows' are listed beside them, with its licence in the price. Not the low-priority price,
        // which is Azure Batch's.)
        if item["productName"].as_str().is_some_and(|p| p.contains("Windows")) || sku.contains("Low Priority") || sku.ends_with(" Spot") != spot || usd <= 0.0 { continue }
        out.insert(size.to_string(), usd);
    }
    Ok(out)
}

/// An on-demand machine's price per hour, estimated from its size when Azure's price list cannot be read (fitted to
/// the list prices of the Dads v6 family in East US: about $0.043 a CPU and $0.0032 a GiB of memory).
pub fn on_demand_usd_per_hour(cpu: u32, ram_gb: u32) -> f64 { cpu as f64 * 0.043 + ram_gb as f64 * 0.0032 }

/// A public address (standard), per hour: every machine has one, to reach GitHub by.
pub const PUBLIC_IPV4_USD_PER_HOUR: f64 = 0.005;

/// A managed disk (premium SSD) of at least this size, per hour: Azure bills the next size it sells (128, 256, 512
/// GiB, …) by the month, some $0.15 for each GiB of that.
pub fn managed_disk_usd_per_hour(disk_gb: u32) -> f64 { disk_gb.max(128).next_power_of_two() as f64 * 0.154 / 730.0 }

/// What a machine pays per hour besides itself: its public address, and its disk when that is not on the machine's own.
pub fn extras_usd_per_hour(disk_gb: u32, own_disk: bool) -> f64 { PUBLIC_IPV4_USD_PER_HOUR + if own_disk { 0.0 } else { managed_disk_usd_per_hour(disk_gb) } }

/// What a machine from Ubuntu's own image is given before anything else: the user GitHub's runner runs as, and,
/// side by side, Docker (Ubuntu's own packages, from Azure's mirror in the machine's region) and GitHub's runner, the
/// newest (GitHub takes no job for one it has retired). An image that has them already skips each.
const PREPARE: &str = r#"# Ubuntu's own image: the runner's user, Docker and GitHub's runner first (each only where it is not there yet).
export DEBIAN_FRONTEND=noninteractive
id runner &>/dev/null || useradd -m -s /bin/bash runner
echo 'runner ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-superci-runner
( command -v docker > /dev/null && command -v jq > /dev/null || { apt-get update -q; apt-get install -y -q --no-install-recommends docker.io docker-buildx docker-compose-v2 jq; } ) > /var/log/superci-prepare.log 2>&1 &
superci_d=$!
if [ ! -x /home/runner/run.sh ]; then
  superci_a=x64; [ "$(uname -m)" = aarch64 ] && superci_a=arm64
  superci_v=$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' https://github.com/actions/runner/releases/latest | sed 's|.*/v||')
  curl -fsSL --retry 3 "https://github.com/actions/runner/releases/download/v$superci_v/actions-runner-linux-$superci_a-$superci_v.tar.gz" | tar xz -C /home/runner
  chown -R runner:runner /home/runner
fi
wait $superci_d
"#;

/// What a spot machine does when Azure gives notice that it takes it back (a `Preempt` event in its Scheduled
/// Events, thirty seconds ahead at least): it tells the control plane (`NOTICE_URL`, a link only this machine has),
/// and lets the job go on until ten seconds before the machine goes: one that ends by itself in that time passes,
/// and is not run again. Then the runner is stopped, so a job still going fails at once, not when GitHub gives up on
/// a runner it no longer hears from. (Azure sends events only to a machine that has asked for them once, which can
/// take two minutes: asked first, beside the rest.)
const SPOT_WATCH: &str = r#"# Azure takes spot machines back with thirty seconds' notice: said to the control plane; the job has until ten seconds
# before the machine goes, and its runner is stopped then if it is still going.
# (A file /tmp/superci-interrupted counts as the notice, to rehearse it: with the seconds left in it, or none.)
( curl -s -m 150 -o /dev/null -H Metadata:true 'http://169.254.169.254/metadata/scheduledevents?api-version=2020-07-01'
  while sleep 3; do
    END=$(date +%s)
    if [ -e /tmp/superci-interrupted ]; then
      LEFT=$(tr -cd 0-9 < /tmp/superci-interrupted | head -c 4)
      [ -n "$LEFT" ] && END=$(( END + LEFT - 10 ))
    else
      E=$(curl -s -m 5 -H Metadata:true 'http://169.254.169.254/metadata/scheduledevents?api-version=2020-07-01') || continue
      echo "$E" | grep -q '"EventType" *: *"Preempt"' || continue
      # When Azure says the machine goes; twenty seconds from now if it does not say.
      WHEN=$(echo "$E" | sed -n 's/.*"NotBefore" *: *"\([^"]*\)".*/\1/p')
      AT=$(date -d "$WHEN" +%s 2>/dev/null) || AT=
      if [ -n "$WHEN" ] && [ -n "$AT" ]; then END=$(( AT - 10 )); else END=$(( END + 20 )); fi
    fi
    echo "superci: Azure is taking this spot machine back; its job has $(( END - $(date +%s) )) seconds to end by itself"
    curl -s -f -m 5 --retry 2 --retry-all-errors -X POST 'NOTICE_URL' 2>/dev/null|bash &>/dev/null
    SEEN=
    while [ "$(date +%s)" -lt "$END" ]; do
      if pgrep -f 'RUNNER_PROCESS' > /dev/null; then SEEN=1; elif [ -n "$SEEN" ]; then break; fi
      sleep 2
    done
    STOP_RUNNER
    break
  done ) &
"#;

/// What a spot machine runs when the control plane has its notice (`SPOT_WATCH`): the reason written as a GitHub
/// error into the output of the job's step running now, as on AWS (see `aws::reclaim_said`).
pub fn reclaim_said(next: &str) -> String {
    crate::aws::reclaim_said(next).replacen("AWS is taking this spot machine back (two minutes’ notice)", "Azure is taking this spot machine back (thirty seconds’ notice)", 1)
}

/// A machine's start-up script (cloud-init runs it as root at its first start): AWS's (see `aws::runner_user_data`),
/// which is written for an image with GitHub's runner and Docker in it, after what puts them on Ubuntu's own image
/// (`PREPARE`). `notice`: for a spot machine, where it says that Azure is taking it back.
pub fn runner_user_data(work: &Work, max_minutes: u32, notice: Option<&str>) -> Result<String> {
    if notice.is_some_and(|url| !(url.starts_with("https://") || crate::io::local_test_address(url)) || !url.bytes().all(|b| b.is_ascii_alphanumeric() || b":/._-?=&".contains(&b))) { return Err("invalid notice link".into()) }
    let script = crate::aws::runner_user_data(work, max_minutes)?;
    // (Every such script sends what it says to its log first: what prepares the machine comes right after.)
    const LOG: &str = "exec > >(tee /var/log/superci.log > /dev/console) 2>&1\n";
    let script = script.replacen(LOG, &format!("{LOG}{PREPARE}"), 1);
    // Before the runner starts. GitHub's runner stops its job on an interrupt; GitLab's on being ended.
    let (at, stop, process) = match work {
        Work::GitHub { .. } => ("cd /home/runner && ", "pkill -INT -f Runner.Listener", "Runner.Listener"),
        Work::GitLab { .. } => ("export GL_URL=", "pkill -TERM -f /tmp/gitlab-runner", "/tmp/gitlab-runner"),
        Work::Fail { .. } => return Ok(script),
    };
    let Some(url) = notice else { return Ok(script) };
    Ok(script.replacen(at, &format!("{}{at}", SPOT_WATCH.replace("NOTICE_URL", url).replace("STOP_RUNNER", stop).replace("RUNNER_PROCESS", process)), 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::Response;
    use std::cell::RefCell;

    /// Azure as a test has it: each request answered in turn by `answer` (method, address, body), every one kept.
    struct Fake<F: Fn(&str, &str, &str) -> (u16, serde_json::Value)>(F, RefCell<Vec<(String, String, String)>>);
    #[async_trait::async_trait(?Send)]
    impl<F: Fn(&str, &str, &str) -> (u16, serde_json::Value)> Http for Fake<F> {
        async fn send(&self, r: Request) -> Result<Response> {
            let body = String::from_utf8_lossy(&r.body).to_string();
            self.1.borrow_mut().push((r.method.clone(), r.url.clone(), body.clone()));
            let (status, v) = (self.0)(&r.method, &r.url, &body);
            if status == 0 { return Err("connection dropped".into()) }
            Ok(Response::new(status, "application/json", v.to_string()))
        }
    }
    fn fake<F: Fn(&str, &str, &str) -> (u16, serde_json::Value)>(f: F) -> Fake<F> { Fake(f, RefCell::default()) }
    struct At;
    impl Clock for At { fn now_ms(&self) -> u64 { 1_800_000_000_000 } }
    struct Still(RefCell<u32>);
    #[async_trait::async_trait(?Send)]
    impl Timer for Still { async fn wake_in(&self, _: u64) -> Result<()> { Ok(()) } async fn pause(&self, _: u64) { *self.0.borrow_mut() += 1 } }
    fn error(code: &str, message: &str) -> serde_json::Value { serde_json::json!({ "error": { "code": code, "message": message } }) }
    fn spec(label: &str) -> Spec { Spec::parse(label, "superci").unwrap().unwrap() }
    fn names(s: &[MachineSize]) -> Vec<&str> { s.iter().map(|s| s.name.as_str()).collect() }

    #[test]
    fn sizes_fit_the_cpus_and_memory_asked_for_the_least_memory_first() {
        // The standard machine: 4 CPUs and 8 GiB, of the families with 2 GiB a CPU, the newest first; then 4 GiB a CPU.
        assert_eq!(names(&sizes(&Spec::default()))[..6], ["Standard_D4alds_v7", "Standard_D4lds_v7", "Standard_D4alds_v6", "Standard_D4lds_v6", "Standard_D4lds_v5", "Standard_D4ads_v7"]);
        // 8 CPUs with 4 GiB each (as a label's CPUs alone ask): the general families, then the compute ones at twice
        // the CPUs for the memory; no memory family beside them.
        let general = sizes(&spec("superci/cpu=8"));
        assert_eq!(names(&general)[..6], ["Standard_D8ads_v7", "Standard_D8ds_v7", "Standard_D8ads_v6", "Standard_D8ds_v6", "Standard_D8ads_v5", "Standard_D16alds_v7"]);
        assert!(general.iter().all(|s| s.ram_gb == 32 && !s.name.starts_with("Standard_E")), "{general:?}");
        // More memory than a general family has for the CPUs: a memory family at that size first (the fewest CPUs),
        // then a general one larger.
        let memory = sizes(&spec("superci/cpu=2/ram=16"));
        assert_eq!(names(&memory)[..4], ["Standard_E2ads_v7", "Standard_E2ds_v7", "Standard_E2ads_v6", "Standard_E2ads_v5"]);
        assert!(memory.iter().any(|s| s.name == "Standard_D4ads_v7"), "{memory:?}");
        // 3 CPUs is the next size up; 96 is the largest; above it, none.
        assert_eq!(sizes(&spec("superci/cpu=3"))[0].cpus, 4);
        assert!(sizes(&spec("superci/cpu=96/ram=384")).iter().all(|s| s.cpus == 96) && sizes(&spec("superci/cpu=128")).is_empty());
        // arm64: Azure's Cobalt; Ampere's v5 families stop at 64 and 32 CPUs.
        let arm = sizes(&spec("superci/arch=arm64/cpu=64/ram=512"));
        assert_eq!(names(&arm), ["Standard_E64pds_v7", "Standard_E64pds_v6"]);
        assert_eq!(names(&sizes(&spec("superci/arch=arm64")))[0], "Standard_D4plds_v7");
        // A size's own disk: 55 GiB a CPU (an NVMe disk), 440 at most up to 48 CPUs and 880 above; 37.5 GiB on v5.
        let own = |name: &str, s: &Spec| sizes(s).into_iter().find(|m| m.name == name).map(|m| (m.own_disk_gb, m.placement));
        assert_eq!(own("Standard_D2alds_v7", &spec("superci/cpu=2/ram=4")), Some((110, "NvmeDisk")));
        assert_eq!(own("Standard_D16ads_v7", &spec("superci/cpu=16")), Some((440, "NvmeDisk")));
        assert_eq!(own("Standard_D64ads_v7", &spec("superci/cpu=64")), Some((880, "NvmeDisk")));
        assert_eq!(own("Standard_D4lds_v5", &Spec::default()), Some((150, "ResourceDisk")));
    }

    #[test]
    fn what_azure_says_is_read_for_what_it_means() {
        let e = |code: &str, message: &str| said(&serde_json::json!({ "code": code, "message": message }), 409);
        assert_eq!(e("OperationNotAllowed", "Operation could not be completed as it results in exceeding approved LowPriorityCores quota."), "QuotaExceeded: Operation could not be completed as it results in exceeding approved LowPriorityCores quota.");
        assert_eq!(e("OperationNotAllowed", "The operation is not allowed for this VM."), "OperationNotAllowed: The operation is not allowed for this VM.");
        assert_eq!(said(&serde_json::Value::Null, 502), "HTTP 502: ");
        for room in ["SkuNotAvailable: no", "AllocationFailed: no", "ZonalAllocationFailed: no", "OverconstrainedAllocationRequest: no", "QuotaExceeded: StandardDadsv7Family", "RequestDisallowedByAzure: not accepting new customers", "InvalidParameter: The requested VM size 'vmSize' Standard_X is not available"] {
            assert!(out_of_room(room), "{room}")
        }
        assert!(!out_of_room("AuthorizationFailed: no") && !out_of_room("InvalidParameter: adminUsername"));
        assert!(region_full("QuotaExceeded: exceeding approved LowPriorityCores quota") && region_full("QuotaExceeded: Total Regional Cores") && region_full("RequestDisallowedByAzure: no"));
        assert!(!region_full("QuotaExceeded: StandardDadsv7Family") && !region_full("SkuNotAvailable: no"));
        assert!(unoffered("InvalidParameter: The requested size for resource 'x' is currently not available in location. 'vmSize'") && !unoffered("SkuNotAvailable: vmSize"));
        assert_eq!((word("SkuNotAvailable: The requested VM size"), word("plain")), ("SkuNotAvailable", "plain"));
        assert!(gone("ResourceNotFound: x") && gone("HTTP 404: ") && !gone("Conflict: x"));
        assert_eq!(machine_name("8726842659909727", "Ab-c_D9xyz"), "superci-8726842659909727-abcd9x");
    }

    fn launch<'a>(sizes: &'a [MachineSize], skip: &'a [String], tags: &'a [(String, String)], timer: &'a Still, spot: bool) -> Launch<'a> {
        Launch { subscription: "sub", group: "superci-p1", region: "swedencentral", name: "superci-7-abc", sizes, skip, ubuntu: "ubuntu26", arm: false, user_data: "#!/bin/bash\necho hi\n",
            disk_gb: 60, tags, spot, ssh_key: "ssh-rsa AAAA", clock: &At, timer, until_ms: u64::MAX }
    }

    #[test]
    fn a_machine_is_asked_for_size_after_size_until_azure_finds_one_a_place() {
        let tags = vec![("superci-plane".to_string(), "p1".to_string())];
        let all = sizes(&Spec::default());
        // The first size refused at once, the second taken and then given no place (removed again), the third up.
        let azure = fake(|method, url, body| {
            let put = method == "PUT";
            match () {
                _ if put && body.contains("Standard_D4alds_v7") => (409, error("SkuNotAvailable", "The requested VM size for resource 'x' is currently not available")),
                _ if put => (201, serde_json::json!({})),
                _ if method == "DELETE" => (202, serde_json::json!({})),
                _ if url.contains("/instanceView") => (200, serde_json::json!({ "statuses": [{ "code": "ProvisioningState/creating" }] })),
                _ => (404, serde_json::Value::Null),
            }
        });
        let timer = Still(RefCell::new(0));
        let mut told = Told::default();
        let started = futures::executor::block_on(start(&azure, "tok", &launch(&all, &[], &tags, &timer, true), &mut told)).unwrap();
        // (Still on its way after the looks: taken as started, a sweep looks again.)
        assert_eq!((started.id.as_str(), started.size.name.as_str(), started.own_disk), ("superci-7-abc-1", "Standard_D4lds_v7", true), "the second under a name of its own");
        assert_eq!(told.refused, vec![("Standard_D4alds_v7".to_string(), "SkuNotAvailable".to_string())]);
        assert_eq!(told.asked.iter().map(|a| a.1.as_str()).collect::<Vec<_>>(), ["SkuNotAvailable", "started"]);
        assert_eq!(*timer.0.borrow(), LOOKS.0 as u32, "looked at {} times, waiting between", LOOKS.0 + 1);
        let calls = azure.1.borrow();
        let put: serde_json::Value = serde_json::from_str(&calls.iter().filter(|c| c.0 == "PUT").last().unwrap().2).unwrap();
        let p = &put["properties"];
        assert_eq!((p["priority"].as_str(), p["evictionPolicy"].as_str(), p["billingProfile"]["maxPrice"].as_i64()), (Some("Spot"), Some("Delete"), Some(-1)));
        assert_eq!(p["storageProfile"]["imageReference"]["offer"], "ubuntu-26_04-lts");
        assert_eq!(p["storageProfile"]["osDisk"]["diffDiskSettings"], serde_json::json!({ "option": "Local", "placement": "NvmeDisk" }));
        assert_eq!(p["networkProfile"]["networkInterfaceConfigurations"][0]["properties"]["ipConfigurations"][0]["properties"]["subnet"]["id"], "/subscriptions/sub/resourceGroups/superci-p1/providers/Microsoft.Network/virtualNetworks/superci-swedencentral/subnets/machines");
        assert_eq!((put["tags"]["superci-plane"].as_str(), p["osProfile"]["customData"].as_str()), (Some("p1"), Some(crate::crypto::b64(b"#!/bin/bash\necho hi\n").as_str())));
        assert!(calls.iter().all(|c| c.0 != "DELETE"), "nothing to remove");
    }

    #[test]
    fn a_machine_azure_finds_no_place_for_is_removed_and_the_next_size_asked() {
        let tags = vec![];
        let all = sizes(&Spec::default());
        let asked = RefCell::new(String::new());
        let azure = fake(|method, url, body| {
            if method == "PUT" { *asked.borrow_mut() = body.to_string(); return (201, serde_json::json!({})) }
            if method == "DELETE" { return (404, error("ResourceNotFound", "gone already")) }
            if url.contains("/instanceView") {
                if asked.borrow().contains("Standard_D4alds_v7") { return (200, serde_json::json!({ "statuses": [{ "code": "ProvisioningState/failed/AllocationFailed", "message": "Allocation failed." }] })) }
                return (200, serde_json::json!({ "statuses": [{ "code": "ProvisioningState/succeeded" }, { "code": "PowerState/running" }] }))
            }
            (500, serde_json::Value::Null)
        });
        let timer = Still(RefCell::new(0));
        let mut told = Told::default();
        let started = futures::executor::block_on(start(&azure, "tok", &launch(&all, &[], &tags, &timer, false), &mut told)).unwrap();
        assert_eq!((started.size.name.as_str(), started.id.as_str()), ("Standard_D4lds_v7", "superci-7-abc-1"));
        assert_eq!(told.refused, vec![("Standard_D4alds_v7".to_string(), "AllocationFailed".to_string())]);
        let calls = azure.1.borrow();
        assert_eq!(calls.iter().filter(|c| c.0 == "DELETE").map(|c| c.1.split('?').next().unwrap().rsplit('/').next().unwrap()).collect::<Vec<_>>(), ["superci-7-abc"], "the one Azure found no place for, removed (not there: fine)");
        assert!(calls.iter().filter(|c| c.0 == "PUT").map(|c| serde_json::from_str::<serde_json::Value>(&c.2).unwrap()["properties"]["osProfile"]["computerName"].as_str().unwrap().to_string()).eq(["superci-7-abc", "superci-7-abc-1"]));
        assert!(calls[0].2.contains("\"priority\"") == false, "on-demand asks for no priority");
        assert_eq!(*timer.0.borrow(), 0, "up at the first look");
    }

    #[test]
    fn a_launch_stops_at_what_no_other_size_would_change() {
        let tags = vec![];
        let all = sizes(&Spec::default());
        let timer = Still(RefCell::new(0));
        let run = |azure: &dyn Http, skip: &[String]| { let mut told = Told::default(); let r = futures::executor::block_on(start(azure, "tok", &launch(&all, skip, &tags, &timer, true), &mut told)); (r, told) };
        // The region's spot vCPUs: no other size is asked for.
        let full = fake(|_, _, _| (409, error("OperationNotAllowed", "Operation could not be completed as it results in exceeding approved LowPriorityCores quota. Current Limit: 3")));
        let (r, told) = run(&full, &[]);
        assert!(r.unwrap_err().starts_with("QuotaExceeded") && told.asked.len() == 1);
        // Something else wrong with the request (a permission): said at once.
        let refused = fake(|_, _, _| (403, error("AuthorizationFailed", "The client does not have authorization")));
        assert!(run(&refused, &[]).0.unwrap_err().starts_with("AuthorizationFailed"));
        // No room in any size: MAX_TRIES of them asked, those to skip not among them, and the last refusal said.
        let none = fake(|_, _, _| (409, error("SkuNotAvailable", "none")));
        let skip = vec![all[0].name.clone()];
        let (r, told) = run(&none, &skip);
        assert_eq!((r.unwrap_err().as_str(), told.asked.len()), ("SkuNotAvailable: none", MAX_TRIES));
        assert!(!told.asked.iter().any(|a| a.0 == all[0].name));
        // Every size skipped: Azure is asked nothing.
        let names: Vec<String> = all.iter().map(|s| s.name.clone()).collect();
        let (r, told) = run(&none, &names);
        assert!(r.unwrap_err().starts_with("SkuNotAvailable: Azure has no machine size for it in swedencentral") && told.asked.is_empty());
        // Past its time: no further size is asked for, what was said last is said.
        let late = Launch { until_ms: 0, ..launch(&all, &[], &tags, &timer, true) };
        let mut told = Told::default();
        assert_eq!((futures::executor::block_on(start(&none, "tok", &late, &mut told)).unwrap_err().as_str(), told.asked.len()), ("SkuNotAvailable: none", 1));
        // A request that cannot be made at all.
        let dropped = fake(|_, _, _| (0, serde_json::Value::Null));
        assert_eq!(run(&dropped, &[]).0.unwrap_err(), "connection dropped");
    }

    #[test]
    fn how_a_machine_stands_is_read_from_its_instance_view() {
        let stand = |status: u16, v: serde_json::Value| futures::executor::block_on(standing(&fake(move |_, _, _| (status, v.clone())), "t", "s", "g", "m"));
        assert_eq!(stand(200, serde_json::json!({ "statuses": [{ "code": "ProvisioningState/succeeded" }, { "code": "PowerState/running" }] })), Ok(Standing::Up));
        assert_eq!(stand(200, serde_json::json!({ "statuses": [{ "code": "ProvisioningState/creating" }] })), Ok(Standing::Coming));
        assert_eq!(stand(200, serde_json::json!({ "statuses": [{ "code": "ProvisioningState/failed/ZonalAllocationFailed", "message": "no room" }] })), Ok(Standing::Failed("ZonalAllocationFailed: no room".into())));
        assert_eq!(stand(200, serde_json::json!({ "statuses": [{ "code": "ProvisioningState/failed", "message": "?" }] })), Ok(Standing::Failed("ProvisioningFailed: ?".into())));
        assert_eq!(stand(404, error("ResourceNotFound", "gone")), Ok(Standing::Gone));
        assert_eq!(stand(500, error("InternalServerError", "x")), Err("InternalServerError: x".into()));
        // Removing one that is gone is done; another error is said.
        let del = |status: u16, v: serde_json::Value| futures::executor::block_on(delete(&fake(move |_, _, _| (status, v.clone())), "t", "s", "g", "m"));
        assert_eq!((del(202, serde_json::json!({})), del(404, error("NotFound", "x"))), (Ok(()), Ok(())));
        assert_eq!(del(409, error("Conflict", "busy")), Err("Conflict: busy".into()));
    }

    #[test]
    fn a_token_is_microsoft_entras_for_the_identity_or_what_it_said() {
        let entra = fake(|_, url, body| {
            assert!(url.ends_with("/tenant1/oauth2/v2.0/token") && body.contains("client_assertion=signed") && body.contains("client_id=client1"));
            (200, serde_json::json!({ "access_token": "arm-token", "expires_in": 3599 }))
        });
        assert_eq!(futures::executor::block_on(token(&entra, "tenant1", "client1", "signed", 1_000)), Ok(Token { access_token: "arm-token".into(), expires_at_ms: 1_000 + 3_599_000 }));
        let refused = fake(|_, _, _| (400, serde_json::json!({ "error": "invalid_client", "error_description": "AADSTS70021: No matching federated identity record found.\r\nTrace ID: x" })));
        assert_eq!(futures::executor::block_on(token(&refused, "t", "c", "a", 0)), Err("invalid_client: AADSTS70021: No matching federated identity record found.".into()));
        let odd = fake(|_, _, _| (500, serde_json::Value::Null));
        assert_eq!(futures::executor::block_on(token(&odd, "t", "c", "a", 0)), Err("HTTP 500: ".into()));
    }

    #[test]
    fn prices_are_linux_ones_spot_or_on_demand_as_azure_lists_them() {
        let list = serde_json::json!({ "Items": [
            { "armSkuName": "Standard_D2ds_v7", "skuName": "Standard_D2ds_v7", "productName": "Virtual Machines Ddsv7-series Linux", "retailPrice": 0.204 },
            { "armSkuName": "Standard_D2ds_v7", "skuName": "Standard_D2ds_v7 Spot", "productName": "Virtual Machines Ddsv7-series Linux", "retailPrice": 0.037699 },
            { "armSkuName": "Standard_D2ds_v7", "skuName": "Standard_D2ds_v7 Spot", "productName": "Virtual Machines Ddsv7-series Windows", "retailPrice": 0.054701 },
            { "armSkuName": "Standard_D2ads_v6", "skuName": "D2ads v6 Low Priority", "productName": "Virtual Machines Dadsv6 Series", "retailPrice": 0.0276 },
            { "armSkuName": "Standard_D2ads_v6", "skuName": "D2ads v6 Spot", "productName": "Virtual Machines Dadsv6 Series", "retailPrice": 0.028042 },
            { "armSkuName": "Standard_D2ads_v6", "skuName": "D2ads v6", "productName": "Virtual Machines Dadsv6 Series", "retailPrice": 0.0 },
            { "skuName": "broken" } ] });
        let azure = fake(move |_, url, _| { assert!(url.contains("armRegionName+eq+%27swedencentral%27") && url.contains("Standard_D2ads_v6")); (200, list.clone()) });
        let sizes = ["Standard_D2ds_v7".to_string(), "Standard_D2ads_v6".to_string()];
        let spot = futures::executor::block_on(prices(&azure, "swedencentral", &sizes, true)).unwrap();
        assert_eq!((spot.get("Standard_D2ds_v7"), spot.get("Standard_D2ads_v6")), (Some(&0.037699), Some(&0.028042)));
        let on_demand = futures::executor::block_on(prices(&azure, "swedencentral", &sizes, false)).unwrap();
        assert_eq!((on_demand.get("Standard_D2ds_v7"), on_demand.get("Standard_D2ads_v6")), (Some(&0.204), None), "a price of nothing is none known");
        assert!(futures::executor::block_on(prices(&azure, "swedencentral", &[], true)).unwrap().is_empty() && azure.1.borrow().len() == 2, "nothing asked for none");
        assert_eq!(futures::executor::block_on(prices(&fake(|_, _, _| (503, serde_json::Value::Null)), "r", &sizes, true)), Err("Azure's price list: HTTP 503".into()));
        // What is billed beside the machine: its address, and a managed disk when its own is too small.
        assert_eq!(extras_usd_per_hour(60, true), PUBLIC_IPV4_USD_PER_HOUR);
        assert!((extras_usd_per_hour(300, false) - (PUBLIC_IPV4_USD_PER_HOUR + 512.0 * 0.154 / 730.0)).abs() < 1e-12);
        assert!((on_demand_usd_per_hour(4, 16) - 0.2232).abs() < 1e-9);
    }

    #[test]
    fn a_machines_script_prepares_ubuntu_and_watches_for_azures_notice() {
        let jit = crate::io::Work::GitHub { jit: "JIT".into() };
        let script = runner_user_data(&jit, 60, Some("https://plane.example/interrupted?runner=r&t=tok")).unwrap();
        let (prepare, watch, runner) = (script.find("useradd -m").unwrap(), script.find("scheduledevents").unwrap(), script.find("./run.sh --jitconfig JIT").unwrap());
        assert!(prepare < watch && watch < runner, "{script}");
        assert!(script.contains("'https://plane.example/interrupted?runner=r&t=tok'") && script.contains("pkill -INT -f Runner.Listener") && script.contains("\"EventType\" *: *\"Preempt\""));
        // On-demand: nothing watches; GitLab's runner is stopped its own way; a failing runner is only prepared for.
        assert!(!runner_user_data(&jit, 60, None).unwrap().contains("scheduledevents"));
        let gitlab = runner_user_data(&crate::io::Work::GitLab { url: "https://gitlab.com".into(), token: "glrt-x".into() }, 60, Some("https://p/interrupted?gl=1&t=t")).unwrap();
        assert!(gitlab.contains("pkill -TERM -f /tmp/gitlab-runner") && gitlab.contains("useradd -m"));
        let fail = runner_user_data(&crate::io::Work::Fail { jit: "JIT".into(), why: "d2h5".into() }, 10, Some("https://p/x")).unwrap();
        assert!(fail.contains("useradd -m") && !fail.contains("scheduledevents"));
        assert_eq!(runner_user_data(&jit, 60, Some("http://p/x")).unwrap_err(), "invalid notice link");
        assert_eq!(runner_user_data(&jit, 60, Some("https://p/x';rm -rf /")).unwrap_err(), "invalid notice link");
        assert!(reclaim_said("Again.").contains("Azure is taking this spot machine back (thirty seconds’ notice). Again."));
    }
}
