//! Client for [SBOM Attest Pro](https://sbom.tensorust.com), the hosted service that keeps
//! checking a release after it ships (feature `pro`, on with `cli`).
//!
//! The free CLI proves an SBOM matches the build at the moment you run it. Pro records
//! every release SBOM you push and then:
//!
//! - re-checks the latest release of each project against new vulnerability advisories
//!   every day and posts to your webhook the first time one affects it;
//! - reports drift from the previous release (components added, removed and upgraded,
//!   changed licences, licences new to the product, new copyleft);
//! - applies your project policy (`fail_on_severity`, `deny_licenses`, ...) so the push
//!   step can fail CI;
//! - returns an Ed25519-signed receipt that links to the previous release's receipt, so
//!   the release history is tamper-evident and anyone can verify a receipt.
//!
//! ```no_run
//! # fn main() -> anyhow::Result<()> {
//! let client = sbom_attest::pro::Client::from_env()?; // SBOM_ATTEST_PRO_KEY
//! let sbom = std::fs::read("target/sbom.cdx.json")?;
//! let report = client.push(&sbom, "my-service", "v1.4.0")?;
//! println!("passed: {}", report["passed"]);
//! # Ok(()) }
//! ```
//!
//! A key comes from <https://sbom.tensorust.com/#pricing>.

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use std::time::Duration;

/// Default service address.
pub const DEFAULT_URL: &str = "https://sbom.tensorust.com";
/// Environment variable read by [`Client::from_env`].
pub const KEY_ENV: &str = "SBOM_ATTEST_PRO_KEY";
/// Where to get a key.
pub const PRICING_URL: &str = "https://sbom.tensorust.com/#pricing";

/// An SBOM Attest Pro API client.
pub struct Client {
    base: String,
    key: String,
    agent: ureq::Agent,
}

/// The outcome of a request the service answered (any HTTP status).
#[derive(Debug, Clone)]
pub struct Reply {
    /// HTTP status.
    pub status: u16,
    /// Parsed JSON body (`Value::Null` when the body was not JSON).
    pub body: Value,
}

impl Client {
    /// A client for `key` against the default service.
    pub fn new(key: impl Into<String>) -> Result<Self> {
        Self::with_url(key, DEFAULT_URL)
    }

    /// A client for `key` against `base` (for a self-hosted proxy).
    pub fn with_url(key: impl Into<String>, base: &str) -> Result<Self> {
        let key = key.into();
        if !key.starts_with("sap_") {
            bail!("an SBOM Attest Pro key starts with sap_live_ (get one at {PRICING_URL})");
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent(concat!("sbom-attest/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            key,
            agent,
        })
    }

    /// Reads the key from `SBOM_ATTEST_PRO_KEY` (and the URL from `SBOM_ATTEST_PRO_URL`).
    pub fn from_env() -> Result<Self> {
        let key = std::env::var(KEY_ENV)
            .ok()
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| {
                anyhow!("{KEY_ENV} is not set: SBOM Attest Pro keys come from {PRICING_URL}")
            })?;
        let url = std::env::var("SBOM_ATTEST_PRO_URL").unwrap_or_else(|_| DEFAULT_URL.to_string());
        Self::with_url(key.trim(), &url)
    }

    fn send(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<Reply> {
        let url = format!("{}{}", self.base, path);
        let auth = format!("Bearer {}", self.key);
        let mut resp = match (method, body) {
            ("GET", _) => self.agent.get(&url).header("Authorization", &auth).call(),
            (_, b) => {
                let req = match method {
                    "PUT" => self.agent.put(&url),
                    _ => self.agent.post(&url),
                };
                req.header("Authorization", &auth)
                    .content_type("application/json")
                    .send(b.unwrap_or(b"{}"))
            }
        }
        .with_context(|| format!("{method} {url}"))?;
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(64 * 1024 * 1024)
            .read_to_string()
            .unwrap_or_default();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok(Reply { status, body })
    }

    fn ok(&self, r: Reply) -> Result<Value> {
        if (200..300).contains(&r.status) {
            return Ok(r.body);
        }
        let msg = r
            .body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("request failed")
            .to_string();
        bail!("SBOM Attest Pro: HTTP {}: {msg}", r.status)
    }

    /// Attests `sbom` (CycloneDX or SPDX JSON bytes) as `release` of `project`. Returns the
    /// report: `passed`, `findings`, `drift`, `violations` and the signed `receipt`.
    /// Pushing the same SBOM for the same release again returns the stored report; a
    /// different SBOM under an existing release name is refused.
    pub fn push(&self, sbom: &[u8], project: &str, release: &str) -> Result<Value> {
        let path = format!(
            "/api/sbom/attest?project={}&release={}",
            enc(project),
            enc(release)
        );
        let r = self.send("POST", &path, Some(sbom))?;
        self.ok(r)
    }

    /// Sets a project's policy and alert webhooks, e.g.
    /// `{"policy":{"fail_on_severity":"high","deny_licenses":["AGPL-3.0-only"]},"webhooks":["https://hooks.slack.com/..."]}`.
    pub fn set_policy(&self, project: &str, body: &Value) -> Result<Value> {
        let r = self.send(
            "PUT",
            &format!("/api/sbom/project?project={}", enc(project)),
            Some(body.to_string().as_bytes()),
        )?;
        self.ok(r)
    }

    /// A project's ledger, policy and alerts, or every project when `project` is `None`.
    pub fn status(&self, project: Option<&str>) -> Result<Value> {
        let r = match project {
            Some(p) => self.send(
                "GET",
                &format!("/api/sbom/project?project={}", enc(p)),
                None,
            )?,
            None => self.send("GET", "/api/sbom/projects", None)?,
        };
        self.ok(r)
    }
}

fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                o.push(b as char)
            }
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

/// One-screen text summary of a push report.
pub fn summary(report: &Value) -> String {
    let mut s = String::new();
    let g = |k: &str| report.get(k).cloned().unwrap_or(Value::Null);
    s.push_str(&format!(
        "{} {}: {} ({} components)\n",
        g("project").as_str().unwrap_or("?"),
        g("release").as_str().unwrap_or("?"),
        if g("passed").as_bool() == Some(true) {
            "PASS"
        } else {
            "FAIL"
        },
        g("components")
    ));
    if let Some(a) = report.get("advisories") {
        s.push_str(&format!(
            "advisories: {} {}\n",
            a["total"], a["by_severity"]
        ));
    }
    for f in report
        .get("findings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(20)
    {
        let fixed = f["fixed"]
            .as_array()
            .map(|v| {
                v.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        s.push_str(&format!(
            "  {} {} {} [{}]{}\n",
            f["component"].as_str().unwrap_or(""),
            f["version"].as_str().unwrap_or(""),
            f["id"].as_str().unwrap_or(""),
            f["severity"].as_str().unwrap_or(""),
            if fixed.is_empty() {
                String::new()
            } else {
                format!(" fixed in {fixed}")
            }
        ));
    }
    if let Some(d) = report.get("drift").filter(|d| !d.is_null()) {
        let n = |k: &str| d[k].as_array().map(|a| a.len()).unwrap_or(0);
        s.push_str(&format!(
            "drift from {}: +{} -{} ~{} upgraded, {} licence changes, new licences {}\n",
            d["previous"].as_str().unwrap_or("?"),
            n("added"),
            n("removed"),
            n("upgraded"),
            n("license_changed"),
            d["new_licenses"]
        ));
    }
    for v in report
        .get("violations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        s.push_str(&format!(
            "  violation {}: {}\n",
            v["rule"].as_str().unwrap_or(""),
            v["detail"].as_str().unwrap_or("")
        ));
    }
    if let Some(r) = report.get("receipt") {
        s.push_str(&format!(
            "receipt #{} {}\n",
            r["body"]["seq"],
            r["hash"].as_str().unwrap_or("")
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_foreign_keys() {
        assert!(Client::new("lbp_live_x").is_err());
        assert!(Client::new("sap_live_0123456789012345678901234567890123456789").is_ok());
    }

    #[test]
    fn encodes_query_values() {
        assert_eq!(enc("org/svc v1+2"), "org%2Fsvc%20v1%2B2");
    }

    #[test]
    fn summarises_reports() {
        let r = serde_json::json!({"project":"p","release":"v1","passed":false,"components":3,
            "advisories":{"total":1,"by_severity":{"high":1}},
            "findings":[{"component":"time","version":"0.1.43","id":"RUSTSEC-2020-0071","severity":"high","fixed":["0.2.23"]}],
            "drift":null,"violations":[{"rule":"fail_on_severity","detail":"time"}],"receipt":{"hash":"ab","body":{"seq":1}}});
        let s = summary(&r);
        assert!(
            s.contains("FAIL")
                && s.contains("RUSTSEC-2020-0071")
                && s.contains("fixed in 0.2.23")
                && s.contains("receipt #1")
        );
    }
}
