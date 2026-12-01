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
    ["SkuNotAvailable", "AllocationFailed", "ZonalAllocationFailed", "OverconstrainedAllocationRequest", "OverconstrainedZonalAllocationRequest", "QuotaExceeded"].iter().any(|c| e.starts_with(c)) || unoffered(e)
}

/// Whether a refusal was for the subscription's limits (its vCPUs of a family, of a region, or of spot machines).
pub fn at_limit(e: &str) -> bool { e.starts_with("QuotaExceeded") }

/// Whether a limit that refused a machine holds for every size in its region (the region's vCPUs in all, or its spot
/// vCPUs), not for one family of sizes: no other size is worth asking for there.
pub fn region_full(e: &str) -> bool { at_limit(e) && (e.contains("LowPriorityCores") || e.contains("Total Regional Cores")) }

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
/// nothing more, and nothing of a job outlives its machine): how its sizes are named (`N`: the CPUs), its memory for
/// each CPU (GiB), whether it is arm64, its own disk for each CPU (GiB), where on it Azure puts an operating system's
/// disk, and its largest size. AMD's and Intel's of the sixth and fifth generation, and Azure's own arm64 (Cobalt)
/// before Ampere's; the newest first.
const FAMILIES: [(&str, u32, bool, f64, &str, u32); 16] = [
    ("Standard_DNalds_v6", 2, false, 55.0, "NvmeDisk", 96), ("Standard_DNlds_v6", 2, false, 55.0, "NvmeDisk", 96), ("Standard_DNlds_v5", 2, false, 37.5, "ResourceDisk", 96),
    ("Standard_DNads_v6", 4, false, 55.0, "NvmeDisk", 96), ("Standard_DNds_v6", 4, false, 55.0, "NvmeDisk", 96), ("Standard_DNads_v5", 4, false, 37.5, "ResourceDisk", 96), ("Standard_DNds_v5", 4, false, 37.5, "ResourceDisk", 96),
    ("Standard_ENads_v6", 8, false, 55.0, "NvmeDisk", 96), ("Standard_ENads_v5", 8, false, 37.5, "ResourceDisk", 96), ("Standard_ENds_v5", 8, false, 37.5, "ResourceDisk", 96),
    ("Standard_DNplds_v6", 2, true, 55.0, "NvmeDisk", 96), ("Standard_DNplds_v5", 2, true, 37.5, "ResourceDisk", 64),
    ("Standard_DNpds_v6", 4, true, 55.0, "NvmeDisk", 96), ("Standard_DNpds_v5", 4, true, 37.5, "ResourceDisk", 64),
    ("Standard_ENpds_v6", 8, true, 55.0, "NvmeDisk", 96), ("Standard_ENpds_v5", 8, true, 37.5, "ResourceDisk", 32),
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
fn machine_body(l: &Launch<'_>, size: &MachineSize) -> serde_json::Value {
    let os_disk = if size.own_disk_gb >= l.disk_gb {
        serde_json::json!({ "createOption": "FromImage", "caching": "ReadOnly", "diskSizeGB": l.disk_gb, "deleteOption": "Delete", "diffDiskSettings": { "option": "Local", "placement": size.placement } })
    } else {
        serde_json::json!({ "createOption": "FromImage", "caching": "ReadWrite", "diskSizeGB": l.disk_gb, "deleteOption": "Delete", "managedDisk": { "storageAccountType": "Premium_LRS" } })
    };
    let subnet = format!("{}/providers/Microsoft.Network/virtualNetworks/{}/subnets/{SUBNET}", group_path(l.subscription, l.group), network_name(l.region));
    let mut properties = serde_json::json!({
        "hardwareProfile": { "vmSize": size.name },
        "storageProfile": { "imageReference": image(l.ubuntu, l.arm), "osDisk": os_disk },
        "osProfile": { "computerName": l.name, "adminUsername": "runner", "customData": crate::crypto::b64(l.user_data.as_bytes()),
            "linuxConfiguration": { "disablePasswordAuthentication": true, "ssh": { "publicKeys": [{ "path": "/home/runner/.ssh/authorized_keys", "keyData": l.ssh_key }] } } },
        "securityProfile": { "securityType": "TrustedLaunch", "uefiSettings": { "secureBootEnabled": true, "vTpmEnabled": true } },
        "networkProfile": { "networkApiVersion": NETWORK, "networkInterfaceConfigurations": [{ "name": l.name, "properties": { "primary": true, "deleteOption": "Delete",
            "ipConfigurations": [{ "name": "ip", "properties": { "primary": true, "subnet": { "id": subnet },
                "publicIPAddressConfiguration": { "name": l.name, "sku": { "name": "Standard" }, "properties": { "deleteOption": "Delete", "publicIPAllocationMethod": "Static" } } } }] } }] },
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

/// One machine of the first size Azure has room for: asked for one size after another (`MAX_TRIES` at most), each
/// looked at until Azure has found it a place or said it has none. A machine Azure found none for is removed.
pub async fn start(http: &dyn Http, token: &str, l: &Launch<'_>, told: &mut Told) -> Result<Started> {
    let mut last = Err(format!("SkuNotAvailable: Azure has no machine size for it in {}", l.region));
    let mut each = l.sizes.iter().filter(|s| !l.skip.contains(&s.name)).take(MAX_TRIES);
    loop {
        let Some(size) = each.next() else { return last };
        let began = l.clock.now_ms();
        let path = machine_path(l.subscription, l.group, l.name);
        let mut made = arm(http, token, "PUT", &format!("{path}?api-version={COMPUTE}"), Some(&machine_body(l, size))).await.map(|_| ());
        if made.is_ok() {
            let mut looks = 0..LOOKS.0;
            made = loop {
                match standing(http, token, l.subscription, l.group, l.name).await {
                    Ok(Standing::Failed(why)) => break Err(why),
                    Ok(Standing::Up) => break Ok(()),
                    // (Not there, or Azure not saying: taken as on its way, and looked at again by a sweep.)
                    _ => {}
                }
                if looks.next().is_none() { break Ok(()) }
                l.timer.pause(LOOKS.1).await;
            };
            // (What Azure left of one it found no place for goes before the next is asked for under its name.)
            if made.is_err() { let _ = delete(http, token, l.subscription, l.group, l.name).await; }
        }
        told.asked.push((size.name.clone(), made.as_ref().err().map_or("started", |e| word(e)).to_string(), l.clock.now_ms().saturating_sub(began)));
        match made {
            Ok(()) => return Ok(Started { id: l.name.to_string(), size: size.clone(), own_disk: size.own_disk_gb >= l.disk_gb }),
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
