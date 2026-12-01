//! Azure's runners from the CLI: what is made in the subscription signed in to, the control plane connected to it
//! with its own identity, and all of it removed again (by `runners delete azure`,
//! and with a control plane deleted). Azure is the test kit's (`superci_testkit::azure`), answering as Azure does.
mod common;
use superci_testkit::azure::{CLIENT_ID, SUBSCRIPTION, TENANT};
use superci_testkit::serve;

/// The workspace signed in with Microsoft too (the person's token for Azure Resource Manager).
fn with_azure(home: &std::path::Path) {
    let file = home.join("workspaces/default/sign-ins.json");
    let mut kept: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    kept["azure"] = serde_json::json!({ "tenant_id": TENANT, "subscription_id": SUBSCRIPTION, "who": "someone@example.com", "token": "azure-token-for-tests", "expires_at_ms": 4102444800000u64 });
    std::fs::write(&file, kept.to_string()).unwrap();
}

#[test]
fn azure_runners_are_made_connected_and_removed_in_the_subscription_signed_in_to() {
    let served = serve(|_| {});
    served.connect_github();
    let home = common::signed_in(&served);
    let run = |args: &[&str]| {
        let o = common::command(&home).args(args).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr))
    };
    let azure = served.github.azure.clone();
    let kept = |part: &str| azure.named(part);
    // Not signed in with Microsoft: said, and nothing made.
    let (ok, said) = run(&["runners", "create", "azure", "--region=swedencentral"]);
    assert!(!ok && said.contains("superci login azure"), "{said}");
    assert!(azure.kept.lock().unwrap().is_empty());
    // Signed in: its resource group, its identity trusting the control plane's tokens, its role in that group alone,
    // and a network in each region; the control plane connected with that identity, Azure's two rows in its order.
    with_azure(&home);
    let (ok, said) = run(&["runners", "create", "azure", "--region=swedencentral,germanywestcentral"]);
    assert!(ok && said.contains("azure"), "{said}");
    let group = format!("superci-{}", served.plane);
    assert_eq!(kept("/resourcegroups/"), [group.as_str()]);
    assert_eq!(kept("/userassignedidentities/"), ["superci-plane"]);
    let credential = azure.kept.lock().unwrap().iter().find(|(k, _)| k.contains("/federatedidentitycredentials/")).map(|(_, v)| v["properties"].clone()).unwrap();
    assert_eq!((credential["issuer"].as_str(), credential["subject"].as_str()), (Some(served.url.as_str()), Some(format!("plane:{}", served.plane).as_str())));
    let role = azure.kept.lock().unwrap().iter().find(|(k, _)| k.contains("/roledefinitions/")).map(|(_, v)| v["properties"].clone()).unwrap();
    assert_eq!(role["assignableScopes"][0].as_str().map(|s| s.ends_with(&format!("/resourceGroups/{group}"))), Some(true), "{role}");
    assert_eq!(kept("/roleassignments/").len(), 1);
    assert_eq!(kept("/virtualnetworks/"), ["superci-germanywestcentral", "superci-swedencentral"]);
    let (ok, said) = run(&["runners", "list"]);
    assert!(ok && said.contains("azure") && said.contains("azure-on-demand"), "{said}");
    let (ok, said) = run(&["status", "--json"]);
    assert!(ok && said.contains(CLIENT_ID) && said.contains("swedencentral"), "{said}");
    // Again: safe to repeat, nothing made twice.
    let (ok, said) = run(&["runners", "create", "azure", "--region=swedencentral,germanywestcentral"]);
    assert!(ok, "{said}");
    assert_eq!((kept("/resourcegroups/").len(), kept("/roleassignments/").len()), (1, 1));
    // Removed: the control plane forgets it, and its resource group (with all in it) and its role go.
    let (ok, said) = run(&["runners", "delete", "azure", "--confirm"]);
    assert!(ok && said.contains("Removed Azure") && !said.contains("Left:"), "{said}");
    assert!(kept("/resourcegroups/").is_empty() && kept("/roledefinitions/").is_empty() && kept("/virtualnetworks/").is_empty(), "{:?}", azure.kept.lock().unwrap().keys().collect::<Vec<_>>());
    let (ok, said) = run(&["runners", "list"]);
    assert!(ok && !said.contains("azure"), "{said}");
    // Added again, then SuperCI stopped: its control plane's part in Azure goes with the control plane.
    let (ok, said) = run(&["runners", "create", "azure", "--region=swedencentral"]);
    assert!(ok, "{said}");
    assert_eq!(kept("/resourcegroups/").len(), 1);
    served.aws.replaying(include_str!("../fixtures/aws/planes/delete.jsonl"), &[("testplane0002", served.plane.as_str()), ("http://new-plane.test", &served.url)]);
    let (ok, said) = run(&["leave", "--confirm"]);
    assert!(ok && said.contains("SuperCI is stopped"), "{said}");
    assert!(kept("/resourcegroups/").is_empty() && kept("/roledefinitions/").is_empty(), "{said}: {:?}", azure.kept.lock().unwrap().keys().collect::<Vec<_>>());
}
