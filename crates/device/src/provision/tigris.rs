//! Tigris: buckets over S3 and bucket-scoped keys over the IAM query API, both signed
//! with SigV4 (region `auto`, services `s3` and `iam`). The admin key stays on the
//! device; a runtime gets only a `no_default_allow` key with one policy on its bucket.

use std::time::SystemTime;

use async_trait::async_trait;
use aws_sigv4::http_request::{
    sign, PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
    UriPathNormalizationMode,
};
use aws_sigv4::sign::v4;
use zeroize::Zeroizing;

use super::{check_base, CloudError, FoundKey, ScopedKey, Storage};

const SERVICE: &str = "tigris";
pub const REGION: &str = "auto";
pub const SCOPE_HEADER: &str = "X-Tigris-Access-Key-Scope";
pub const SCOPE: &str = "no_default_allow";
const IAM_VERSION: &str = "2010-05-08";

fn unreachable(e: impl std::fmt::Display) -> CloudError {
    CloudError::Unreachable(SERVICE, e.to_string())
}

/// The SigV4 headers (`authorization`, `x-amz-date`, and for S3
/// `x-amz-content-sha256`) for one request. `url` is already percent-encoded.
#[allow(clippy::too_many_arguments)]
pub fn sign_headers(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    key_id: &str,
    secret: &str,
    region: &str,
    service: &str,
    time: SystemTime,
) -> Result<Vec<(String, String)>, CloudError> {
    let identity =
        aws_credential_types::Credentials::new(key_id, secret, None, None, "pdsswarm").into();
    let mut settings = SigningSettings::default();
    if service == "s3" {
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
    }
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(time)
        .settings(settings)
        .build()
        .map_err(|e| CloudError::Invalid(e.to_string()))?
        .into();
    let req = SignableRequest::new(
        method,
        url,
        headers.iter().copied(),
        SignableBody::Bytes(body),
    )
    .map_err(|e| CloudError::Invalid(e.to_string()))?;
    let (instructions, _) = sign(req, &params)
        .map_err(|e| CloudError::Invalid(e.to_string()))?
        .into_parts();
    Ok(instructions
        .headers()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect())
}

/// Every `<tag>…</tag>` in `xml`, in order.
pub fn xml_tags(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        out.push(unescape(&after[..j]));
        rest = &after[j + close.len()..];
    }
    out
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    xml_tags(xml, tag).into_iter().next()
}

/// The policy a runtime's key gets: everything on its own bucket but deleting the
/// bucket itself, nothing else.
pub fn bucket_policy(bucket: &str) -> String {
    let resource = [
        format!("arn:aws:s3:::{bucket}"),
        format!("arn:aws:s3:::{bucket}/*"),
    ];
    serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:*"], "Resource": resource},
            {"Effect": "Deny", "Action": ["s3:DeleteBucket"], "Resource": resource},
        ],
    })
    .to_string()
}

pub struct Tigris {
    s3: url::Url,
    iam: url::Url,
    key_id: String,
    secret: Zeroizing<String>,
    http: reqwest::Client,
    /// The first wait before a `BucketNotEmpty` DeleteBucket is tried again; each later
    /// wait doubles it.
    retry: std::time::Duration,
}

/// How many times DeleteBucket is sent before a `BucketNotEmpty` is final.
const DELETE_BUCKET_TRIES: u32 = 5;

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
}

impl Tigris {
    pub fn new(
        s3: &str,
        iam: &str,
        key_id: &str,
        secret: Zeroizing<String>,
    ) -> Result<Tigris, CloudError> {
        Ok(Tigris {
            s3: check_base(s3).map_err(CloudError::Invalid)?,
            iam: check_base(iam).map_err(CloudError::Invalid)?,
            key_id: key_id.into(),
            secret,
            http: crate::http::client(crate::http::Config::provider(
                std::time::Duration::from_secs(60),
            ))
            .map_err(unreachable)?,
            retry: std::time::Duration::from_secs(1),
        })
    }

    /// The first wait before a `BucketNotEmpty` is retried (tests shorten it).
    pub fn with_retry(mut self, retry: std::time::Duration) -> Tigris {
        self.retry = retry;
        self
    }

    async fn send(
        &self,
        method: reqwest::Method,
        url: url::Url,
        service: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<Answer, CloudError> {
        let signed = sign_headers(
            method.as_str(),
            url.as_str(),
            headers,
            &body,
            &self.key_id,
            &self.secret,
            REGION,
            service,
            SystemTime::now(),
        )?;
        let mut rb = self.http.request(method, url);
        for (k, v) in headers.iter().copied() {
            rb = rb.header(k, v);
        }
        for (k, v) in &signed {
            rb = rb.header(k, v);
        }
        let r = rb.body(body).send().await.map_err(unreachable)?;
        let status = r.status().as_u16();
        let headers = r.headers().clone();
        let body = r.text().await.map_err(unreachable)?;
        Ok(Answer {
            status,
            headers,
            body,
        })
    }

    fn api_error(a: Answer) -> CloudError {
        CloudError::Api {
            service: SERVICE,
            status: a.status,
            code: xml_tag(&a.body, "Code"),
            body: a.body,
        }
    }

    fn object_url(&self, bucket: &str, key: Option<&str>) -> url::Url {
        let mut u = self.s3.clone();
        {
            let mut segs = u.path_segments_mut().expect("http base");
            segs.pop_if_empty().push(bucket);
            if let Some(k) = key {
                segs.extend(k.split('/'));
            }
        }
        u
    }

    async fn s3(
        &self,
        method: reqwest::Method,
        url: url::Url,
        body: Vec<u8>,
    ) -> Result<Answer, CloudError> {
        self.send(method, url, "s3", &[], body).await
    }

    /// One IAM query action; a non-2xx answer is the error.
    async fn iam(
        &self,
        action: &str,
        params: &[(&str, &str)],
        headers: &[(&str, &str)],
    ) -> Result<Answer, CloudError> {
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("Action", action);
            form.append_pair("Version", IAM_VERSION);
            for (k, v) in params {
                form.append_pair(k, v);
            }
            form.finish().into_bytes()
        };
        let mut all = vec![(
            "content-type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )];
        all.extend_from_slice(headers);
        let a = self
            .send(reqwest::Method::POST, self.iam.clone(), "iam", &all, body)
            .await?;
        if !(200..300).contains(&a.status) {
            return Err(Self::api_error(a));
        }
        Ok(a)
    }

    /// `iam`, where a missing entity counts as done.
    async fn iam_gone_ok(&self, action: &str, params: &[(&str, &str)]) -> Result<(), CloudError> {
        match self.iam(action, params, &[]).await {
            Ok(_) => Ok(()),
            Err(e) if e.status() == Some(404) || e.code() == Some("NoSuchEntity") => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn list_objects(&self, bucket: &str) -> Result<Vec<String>, CloudError> {
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut u = self.object_url(bucket, None);
            u.query_pairs_mut().append_pair("list-type", "2");
            if let Some(t) = &token {
                u.query_pairs_mut().append_pair("continuation-token", t);
            }
            let a = self.s3(reqwest::Method::GET, u, Vec::new()).await?;
            if a.status == 404 {
                return Ok(keys);
            }
            if a.status != 200 {
                return Err(Self::api_error(a));
            }
            keys.extend(xml_tags(&a.body, "Key"));
            token = xml_tag(&a.body, "NextContinuationToken");
            if xml_tag(&a.body, "IsTruncated").as_deref() != Some("true") || token.is_none() {
                return Ok(keys);
            }
        }
    }
}

#[async_trait]
impl Storage for Tigris {
    async fn create_bucket(&self, name: &str) -> Result<(), CloudError> {
        let a = self
            .s3(
                reqwest::Method::PUT,
                self.object_url(name, None),
                Vec::new(),
            )
            .await?;
        match a.status {
            200 => Ok(()),
            409 if xml_tag(&a.body, "Code").as_deref() == Some("BucketAlreadyOwnedByYou") => Ok(()),
            _ => Err(Self::api_error(a)),
        }
    }

    async fn delete_bucket(&self, name: &str) -> Result<(), CloudError> {
        // Tigris answers `BucketNotEmpty` for a while after the last object is deleted
        // (the live check: every DeleteBucket failed once, then listed 0 objects and 0
        // versions): listed, emptied and asked again a few times, waiting longer each
        // time, before that answer stands.
        let mut wait = self.retry;
        for attempt in 1..=DELETE_BUCKET_TRIES {
            for key in self.list_objects(name).await? {
                let a = self
                    .s3(
                        reqwest::Method::DELETE,
                        self.object_url(name, Some(&key)),
                        Vec::new(),
                    )
                    .await?;
                if !matches!(a.status, 200 | 204 | 404) {
                    return Err(Self::api_error(a));
                }
            }
            let a = self
                .s3(
                    reqwest::Method::DELETE,
                    self.object_url(name, None),
                    Vec::new(),
                )
                .await?;
            match a.status {
                200 | 204 | 404 => return Ok(()),
                409 if attempt < DELETE_BUCKET_TRIES
                    && xml_tag(&a.body, "Code").as_deref() == Some("BucketNotEmpty") =>
                {
                    tokio::time::sleep(wait).await;
                    wait *= 2;
                }
                _ => return Err(Self::api_error(a)),
            }
        }
        unreachable!("the last attempt returns")
    }

    async fn bucket_exists(&self, name: &str) -> Result<bool, CloudError> {
        let a = self
            .s3(
                reqwest::Method::HEAD,
                self.object_url(name, None),
                Vec::new(),
            )
            .await?;
        match a.status {
            200 => Ok(true),
            404 => Ok(false),
            _ => Err(Self::api_error(a)),
        }
    }

    async fn scoped_key(&self, name: &str, bucket: &str) -> Result<ScopedKey, CloudError> {
        let a = self
            .iam(
                "CreateAccessKey",
                &[("UserName", name)],
                &[(SCOPE_HEADER, SCOPE)],
            )
            .await?;
        let id = xml_tag(&a.body, "AccessKeyId")
            .ok_or_else(|| CloudError::Invalid("CreateAccessKey without an id".into()))?;
        let secret = Zeroizing::new(
            xml_tag(&a.body, "SecretAccessKey")
                .ok_or_else(|| CloudError::Invalid("CreateAccessKey without a secret".into()))?,
        );
        let scope = a
            .headers
            .get(SCOPE_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if scope != SCOPE {
            // A key that can do more than its policy says never reaches a runtime.
            self.delete_key(Some(&id), None).await?;
            return Err(CloudError::Invalid(format!(
                "Tigris made key {id} with scope {scope:?}, not {SCOPE}"
            )));
        }
        let doc = bucket_policy(bucket);
        let p = self
            .iam(
                "CreatePolicy",
                &[("PolicyName", name), ("PolicyDocument", &doc)],
                &[],
            )
            .await?;
        let arn = xml_tag(&p.body, "Arn")
            .ok_or_else(|| CloudError::Invalid("CreatePolicy without an Arn".into()))?;
        self.iam(
            "AttachUserPolicy",
            &[("UserName", &id), ("PolicyArn", &arn)],
            &[],
        )
        .await?;
        Ok(ScopedKey {
            id,
            policy_arn: arn,
            secret,
        })
    }

    async fn find_key(&self, name: &str) -> Result<FoundKey, CloudError> {
        let keys = self.iam("ListAccessKeys", &[], &[]).await?;
        let key_id = keys
            .body
            .split("<member>")
            .skip(1)
            .find(|m| xml_tag(m, "UserName").as_deref() == Some(name))
            .and_then(|m| xml_tag(m, "AccessKeyId"));
        let policies = self.iam("ListPolicies", &[], &[]).await?;
        let policy_arn = policies
            .body
            .split("<member>")
            .skip(1)
            .find(|m| xml_tag(m, "PolicyName").as_deref() == Some(name))
            .and_then(|m| xml_tag(m, "Arn"));
        Ok(FoundKey { key_id, policy_arn })
    }

    async fn delete_key(
        &self,
        key_id: Option<&str>,
        policy_arn: Option<&str>,
    ) -> Result<(), CloudError> {
        if let (Some(id), Some(arn)) = (key_id, policy_arn) {
            self.iam_gone_ok("DetachUserPolicy", &[("UserName", id), ("PolicyArn", arn)])
                .await?;
        }
        if let Some(arn) = policy_arn {
            self.iam_gone_ok("DeletePolicy", &[("PolicyArn", arn)])
                .await?;
        }
        if let Some(id) = key_id {
            self.iam_gone_ok("DeleteAccessKey", &[("AccessKeyId", id)])
                .await?;
        }
        Ok(())
    }

    async fn check_credentials(&self) -> Result<(), CloudError> {
        let a = self
            .s3(reqwest::Method::GET, self.s3.clone(), Vec::new())
            .await?;
        if a.status != 200 {
            return Err(Self::api_error(a));
        }
        Ok(())
    }

    fn s3_endpoint(&self) -> String {
        self.s3.as_str().trim_end_matches('/').to_string()
    }
}
