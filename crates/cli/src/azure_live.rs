//! A control plane on this computer that runs a job on a real Azure machine, end to end: served to the internet
//! through a Cloudflare quick tunnel (`cloudflared` beside it, `SUPERCI_CLOUDFLARED`), so that Microsoft Entra can
//! read its keys and the machine can reach it; connected to the subscription `az login` signed in to, as the
//! dashboard connects one; given a run from a computer whose job asks for an Azure spot machine, whose runner then
//! takes its job from this control plane, runs it, and ends; and everything in Azure removed again.
//! (`SUPERCI_CLOUDFLARED=/path/to/cloudflared cargo test -p superci live_azure_runs_a_job -- --ignored --nocapture`.)
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};


use superci_core::io::{self, Clock, Request, Response, Store, Timer};
use superci_core::plane::{Cache, Config, ControlPlane};

use crate::aws::Blocking;

#[derive(Default)]
struct Mem(RefCell<BTreeMap<String, String>>);
#[async_trait::async_trait(?Send)]
impl Store for Mem {
    async fn get(&self, k: &str) -> io::Result<Option<String>> { Ok(self.0.borrow().get(k).cloned()) }
    async fn put(&self, k: &str, v: String) -> io::Result<()> { self.0.borrow_mut().insert(k.into(), v); Ok(()) }
    async fn put_if_absent(&self, k: &str, v: String) -> io::Result<bool> { let mut m = self.0.borrow_mut(); if m.contains_key(k) { return Ok(false) } m.insert(k.into(), v); Ok(true) }
    async fn delete(&self, k: &str) -> io::Result<()> { self.0.borrow_mut().remove(k); Ok(()) }
    async fn list(&self, p: &str) -> io::Result<Vec<(String, String)>> { Ok(self.0.borrow().iter().filter(|(k, _)| k.starts_with(p)).map(|(k, v)| (k.clone(), v.clone())).collect()) }
}

struct Now;
impl Clock for Now { fn now_ms(&self) -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 } }
struct Sleeps;
#[async_trait::async_trait(?Send)]
impl Timer for Sleeps {
    async fn wake_in(&self, _ms: u64) -> io::Result<()> { Ok(()) }
    async fn pause(&self, ms: u64) { std::thread::sleep(std::time::Duration::from_millis(ms)) }
    async fn hold(&self, _ms: u64) {}
}

/// One request off a connection.
fn read(stream: &std::net::TcpStream) -> Option<(String, String, Vec<(String, String)>, Vec<u8>)> {
    let mut r = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut p = line.split_whitespace();
    let (method, target) = (p.next()?.to_string(), p.next()?.to_string());
    let (mut headers, mut len) = (vec![], 0usize);
    loop {
        let mut h = String::new();
        r.read_line(&mut h).ok()?;
        if h.trim().is_empty() { break }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") { len = v.trim().parse().unwrap_or(0) }
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).ok()?;
    Some((method, target, headers, body))
}

fn write(mut out: std::net::TcpStream, r: &Response) {
    let mut head = format!("HTTP/1.1 {} X\r\ncontent-length: {}\r\nconnection: close\r\n", r.status, r.body.len());
    for (k, v) in &r.headers { head.push_str(&format!("{k}: {v}\r\n")) }
    let _ = out.write_all(&[format!("{head}\r\n").as_bytes(), &r.body[..]].concat());
}

#[test]
#[ignore]
fn live_azure_runs_a_job() {
    use futures::executor::block_on;
    let az = |args: &[&str]| String::from_utf8_lossy(&std::process::Command::new("az").args(args).output().unwrap().stdout).trim().to_string();
    let region = std::env::var("SUPERCI_AZURE_REGION").unwrap_or_else(|_| "swedencentral".into());
    let label = std::env::var("SUPERCI_AZURE_LABEL").unwrap_or_else(|_| "superci/provider=azure/cpu=2".into());
    let mut session = crate::azure::Session::for_test("", &az(&["account", "show", "--query", "id", "-o", "tsv"]), &az(&["account", "get-access-token", "--resource", "https://management.azure.com/", "--query", "accessToken", "-o", "tsv"]));
    // Served here, and to the internet through a quick tunnel.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut tunnel = std::process::Command::new(std::env::var("SUPERCI_CLOUDFLARED").unwrap_or_else(|_| "cloudflared".into())).args(["tunnel", "--no-autoupdate", "--url", &format!("http://127.0.0.1:{port}")])
        .stderr(std::process::Stdio::piped()).spawn().expect("cloudflared");
    let mut lines = BufReader::new(tunnel.stderr.take().unwrap()).lines();
    let url = loop { let l = lines.next().unwrap().unwrap(); if let Some(at) = l.find("https://").filter(|_| l.contains(".trycloudflare.com")) { break l[at..].split_whitespace().next().unwrap().to_string() } };
    std::thread::spawn(move || for _ in lines {});
    eprintln!("control plane at {url}");
    let plane_id = format!("live{}", superci_core::crypto::random_id(8));
    let key = superci_core::crypto::random_token(24);
    let mut config = Config::new(plane_id.clone());
    config.device_keys = vec![(u64::MAX, key.clone())];
    config.containers = false;
    let (store, http, cache) = (Mem::default(), Blocking::new(), Cache::default());
    let plane = ControlPlane { store: &store, http: &http, clock: &Now, timer: &Sleeps, config: &config, cache: &cache, containers: None };
    let asked = |method: &str, path: &str, body: serde_json::Value| block_on(plane.handle(Request::new(method, &format!("{url}{path}")).with_header("authorization", &format!("Bearer {key}")).with_body(body.to_string())));
    // (Its address as the control plane knows it, before anything is asked of it from outside.)
    asked("GET", "/health", serde_json::Value::Null);
    // Its RSA key made first, and its public documents served by a thread of their own: Microsoft Entra reads them
    // while the control plane waits on Entra. Everything else is the control plane's, one request at a time.
    block_on(store.put("identity:rsa", superci_core::io::json(&superci_core::crypto::RsaKeyStore::generate()))).unwrap();
    let docs: Vec<(String, Vec<u8>)> = ["/.well-known/openid-configuration", "/.well-known/jwks.json"].iter().map(|p| (p.to_string(), asked("GET", p, serde_json::Value::Null).body)).collect();
    let (to_plane, requests) = std::sync::mpsc::channel::<(std::net::TcpStream, String, String, Vec<(String, String)>, Vec<u8>)>();
    std::thread::spawn(move || for stream in listener.incoming().flatten() {
        let Some((method, target, headers, body)) = read(&stream) else { continue };
        match docs.iter().find(|(p, _)| *p == target) {
            Some((_, doc)) => write(stream, &Response::new(200, "application/json", doc.clone())),
            None => { let _ = to_plane.send((stream, method, target, headers, body)); }
        }
    });
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let connected = crate::azure::connect_runners(&mut session, &url, &plane_id, std::slice::from_ref(&region)).unwrap();
        let ssh = superci_core::crypto::RsaKeyStore::generate().ssh_public().unwrap();
        let body = serde_json::json!({ "tenantId": connected.tenant_id, "subscriptionId": session.subscription_id, "clientId": connected.client_id, "region": region, "sshKey": ssh });
        let serve_for = |secs: u64, until: &dyn Fn() -> bool| {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
            let mut swept = std::time::Instant::now();
            while std::time::Instant::now() < end && !until() {
                if let Ok((stream, method, target, headers, body)) = requests.recv_timeout(std::time::Duration::from_millis(500)) {
                    let mut req = Request::new(&method, &format!("{url}{target}")).with_body(body);
                    for (k, v) in headers { req = req.with_header(&k, &v) }
                    let res = block_on(plane.handle(req));
                    if !target.starts_with("/runner/") || res.status >= 400 { eprintln!("{method} {} -> {}", target.split('?').next().unwrap_or_default(), res.status) }
                    write(stream, &res);
                }
                if swept.elapsed().as_secs() >= 20 { swept = std::time::Instant::now(); let _ = block_on(plane.alarm()); }
            }
        };
        // Microsoft Entra reads its keys from here as it is connected, and takes a while to know its new credential.
        let mut said = serde_json::Value::Null;
        for _ in 0..30 {
            said = serde_json::from_slice(&asked("POST", "/azure/accounts", body.clone()).body).unwrap_or_default();
            eprintln!("connect: {said}");
            if said["connected"] == true { break }
            serve_for(10, &|| false);
        }
        assert_eq!(said["connected"], true, "{said}");
        let workflow = format!("on: push\njobs:\n  hello:\n    runs-on: {label}\n    steps:\n      - run: echo \"hello from $(hostname) on $(nproc) CPUs\" && uname -m && docker version --format '{{{{.Server.Version}}}}' && df -h / | tail -1\n");
        let run = asked("POST", "/runs", serde_json::json!({ "workflow": workflow, "path": ".github/workflows/hello.yml", "repository": "acme/hello", "ref": "refs/heads/main" }));
        let run: serde_json::Value = serde_json::from_slice(&run.body).unwrap();
        eprintln!("run: {run}");
        let id = run["run_id"].as_str().unwrap().to_string();
        let job = || { let r = asked("GET", &format!("/run?id={id}"), serde_json::Value::Null); serde_json::from_slice::<serde_json::Value>(&r.body).unwrap_or_default()["jobs"][0].clone() };
        let started = std::time::Instant::now();
        let seen = std::cell::RefCell::new(String::new());
        serve_for(900, &|| {
            let j = job();
            let now = format!("{} {} {}", j["state"], j["machine_type"], j["error"]);
            if now != *seen.borrow() { eprintln!("{:>4}s job: {now}", started.elapsed().as_secs()); *seen.borrow_mut() = now }
            !["waiting", "launching", "launched", "running"].contains(&j["state"].as_str().unwrap_or("waiting"))
        });
        let j = job();
        eprintln!("job ended: {}", serde_json::to_string_pretty(&j).unwrap());
        let log = asked("GET", &format!("/job/log?id={}", j["job_id"].as_str().map(str::to_string).unwrap_or_else(|| j["job_id"].to_string())), serde_json::Value::Null);
        eprintln!("log: {}", String::from_utf8_lossy(&log.body).chars().take(4000).collect::<String>());
        assert_eq!((j["state"].as_str(), j["conclusion"].as_str()), (Some("done"), Some("success")), "{j}");
    }));
    let _ = tunnel.kill();
    crate::azure::disconnect_runners(&mut session, &plane_id).unwrap();
    if let Err(p) = result { std::panic::resume_unwind(p) }
}
