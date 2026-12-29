//! A mock of Tigris: S3 bucket calls and the IAM query API, on two loopback ports.
//! Buckets are the runtime's own in-memory buckets, shared through [`Cloud`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, Response};
use pdsswarm_runtime::bucket::Bucket;

use super::{read_call, reply, serve, Call, Cloud, MockKey};

pub const TIGRIS_ADMIN_ID: &str = "tid_admin";
pub const TIGRIS_ADMIN_SECRET: &str = "tsec_admin";

#[derive(Default)]
pub struct TigrisState {
    pub calls: Vec<Call>,
    /// `arn` → `(name, document, buckets)`.
    pub policies: BTreeMap<String, (String, String, Vec<String>)>,
    /// key id → attached policy ARNs.
    pub attached: BTreeMap<String, Vec<String>>,
    /// `"{Action}"` or `"{METHOD} {path}"` substrings whose next call succeeds but whose
    /// answer is lost.
    pub crash_after: Vec<String>,
    /// The scope `CreateAccessKey` echoes, whatever was asked.
    pub echo_scope: Option<String>,
    /// `(pattern, status, code)`: the next call whose `"{Action}"` or
    /// `"{METHOD} {path}"` contains the pattern fails with that status and error code.
    pub fail_next: Vec<(String, u16, String)>,
    /// Keys per `ListObjectsV2` page (every key on one page when unset).
    pub page_size: Option<usize>,
    /// Truncated pages come without a `NextContinuationToken` (a broken listing).
    pub no_token: bool,
    /// The next this many DeleteBucket calls on an emptied bucket answer
    /// `409 BucketNotEmpty`, as Tigris does just after the last object is deleted.
    pub lagging_deletes: u32,
    next: u64,
}

pub struct MockTigris {
    pub s3_url: String,
    pub iam_url: String,
    pub state: Arc<Mutex<TigrisState>>,
    pub cloud: Arc<Cloud>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl MockTigris {
    pub async fn start(cloud: Arc<Cloud>) -> MockTigris {
        let state = Arc::new(Mutex::new(TigrisState::default()));
        let (s, c) = (state.clone(), cloud.clone());
        let s3 = axum::Router::new().fallback(move |req: Request<Body>| {
            let (s, c) = (s.clone(), c.clone());
            async move { s3_handle(&s, &c, req).await }
        });
        let (s, c) = (state.clone(), cloud.clone());
        let iam = axum::Router::new().fallback(move |req: Request<Body>| {
            let (s, c) = (s.clone(), c.clone());
            async move { iam_handle(&s, &c, req).await }
        });
        let (s3_url, t1) = serve(s3).await;
        let (iam_url, t2) = serve(iam).await;
        *cloud.s3_url.lock().unwrap() = Some(s3_url.clone());
        MockTigris {
            s3_url,
            iam_url,
            state,
            cloud,
            tasks: vec![t1, t2],
        }
    }

    pub fn calls(&self) -> Vec<Call> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn actions(&self) -> Vec<String> {
        self.calls()
            .iter()
            .filter_map(|c| form(&c.body).get("Action").cloned())
            .collect()
    }

    pub fn fail_next(&self, pattern: &str, status: u16, code: &str) {
        self.state
            .lock()
            .unwrap()
            .fail_next
            .push((pattern.into(), status, code.into()));
    }

    pub fn crash_after(&self, pattern: &str) {
        self.state.lock().unwrap().crash_after.push(pattern.into());
    }

    pub fn bucket(&self, name: &str) -> Option<Bucket> {
        self.cloud.buckets.lock().unwrap().get(name).cloned()
    }

    pub fn key(&self, id: &str) -> Option<MockKey> {
        self.cloud.keys.lock().unwrap().get(id).cloned()
    }

    /// Every key and its name.
    pub fn keys(&self) -> Vec<(String, MockKey)> {
        self.cloud
            .keys
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn buckets(&self) -> Vec<String> {
        self.cloud.buckets.lock().unwrap().keys().cloned().collect()
    }
}

impl Drop for MockTigris {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

pub fn form(body: &[u8]) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(body)
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn xml(status: u16, body: String) -> Response<Body> {
    reply(status, &[("content-type", "application/xml".into())], body)
}

fn s3_error(status: u16, code: &str) -> Response<Body> {
    xml(
        status,
        format!("<Error><Code>{code}</Code><Message>{code}</Message></Error>"),
    )
}

fn iam_error(status: u16, code: &str) -> Response<Body> {
    xml(
        status,
        format!("<ErrorResponse><Error><Code>{code}</Code><Message>{code}</Message></Error></ErrorResponse>"),
    )
}

/// The key id and the credential scope (`{region}/{service}`) of a SigV4 header.
fn credential(call: &Call) -> Option<(String, String)> {
    let auth = call.header("authorization")?;
    let cred = auth.split("Credential=").nth(1)?.split(',').next()?;
    let mut parts = cred.split('/');
    let id = parts.next()?.to_string();
    let _date = parts.next()?;
    let region = parts.next()?;
    let service = parts.next()?;
    Some((id, format!("{region}/{service}")))
}

fn lost() -> Response<Body> {
    let stream = futures::stream::once(async {
        Err::<axum::body::Bytes, std::io::Error>(std::io::Error::other("connection lost"))
    });
    Response::builder()
        .status(200)
        .header("content-length", "100")
        .body(Body::from_stream(stream))
        .unwrap()
}

fn take_fail(s: &Arc<Mutex<TigrisState>>, key: &str) -> Option<(u16, String)> {
    let mut st = s.lock().unwrap();
    let i = st
        .fail_next
        .iter()
        .position(|(p, ..)| key.contains(p.as_str()))?;
    let (_, status, code) = st.fail_next.remove(i);
    Some((status, code))
}

fn take_crash(s: &Arc<Mutex<TigrisState>>, key: &str) -> bool {
    let mut st = s.lock().unwrap();
    match st.crash_after.iter().position(|p| key.contains(p.as_str())) {
        Some(i) => {
            st.crash_after.remove(i);
            true
        }
        None => false,
    }
}

async fn s3_handle(
    s: &Arc<Mutex<TigrisState>>,
    c: &Arc<Cloud>,
    req: Request<Body>,
) -> Response<Body> {
    let call = read_call(req).await;
    s.lock().unwrap().calls.push(call.clone());
    match credential(&call) {
        Some((id, scope)) if id == TIGRIS_ADMIN_ID && scope == "auto/s3" => {}
        _ => return s3_error(403, "AccessDenied"),
    }
    let key = format!("{} {}", call.method, call.path);
    if let Some((status, code)) = take_fail(s, &key) {
        return s3_error(status, &code);
    }
    // Tigris just after the last object is deleted (the live check): DeleteBucket on a
    // bucket that lists empty still answers BucketNotEmpty, for a while.
    let bucket = call.path.trim_start_matches('/');
    if call.method == "DELETE" && !bucket.is_empty() && !bucket.contains('/') {
        let b = c.buckets.lock().unwrap().get(bucket).cloned();
        if let Some(b) = b {
            if b.list_keys("").await.unwrap().is_empty() {
                let mut st = s.lock().unwrap();
                if st.lagging_deletes > 0 {
                    st.lagging_deletes -= 1;
                    return s3_error(409, "BucketNotEmpty");
                }
            }
        }
    }
    let paging = {
        let st = s.lock().unwrap();
        (st.page_size, st.no_token)
    };
    let resp = s3_route(c, &call, paging).await;
    if take_crash(s, &key) {
        return lost();
    }
    resp
}

async fn s3_route(
    c: &Arc<Cloud>,
    call: &Call,
    (page_size, no_token): (Option<usize>, bool),
) -> Response<Body> {
    let path = call.path.trim_start_matches('/');
    let (bucket, object) = match path.split_once('/') {
        Some((b, o)) => (b.to_string(), Some(percent_decode(o))),
        None => (path.to_string(), None),
    };
    let existing = c.buckets.lock().unwrap().get(&bucket).cloned();
    match (call.method.as_str(), bucket.is_empty(), object) {
        ("GET", true, _) => {
            let names: String = c
                .buckets
                .lock()
                .unwrap()
                .keys()
                .map(|b| format!("<Bucket><Name>{b}</Name></Bucket>"))
                .collect();
            xml(
                200,
                format!(
                    "<ListAllMyBucketsResult><Buckets>{names}</Buckets></ListAllMyBucketsResult>"
                ),
            )
        }
        ("PUT", false, None) => {
            if existing.is_some() {
                return s3_error(409, "BucketAlreadyOwnedByYou");
            }
            c.buckets.lock().unwrap().insert(bucket, Bucket::memory());
            xml(200, String::new())
        }
        ("HEAD", false, None) => match existing {
            Some(_) => reply(200, &[], ""),
            None => reply(404, &[], ""),
        },
        ("GET", false, None) => {
            let Some(b) = existing else {
                return s3_error(404, "NoSuchBucket");
            };
            let mut keys = b.list_keys("").await.unwrap();
            keys.sort();
            // Pages continue after the token, which is the last key of the page before.
            let q: BTreeMap<String, String> = url::form_urlencoded::parse(call.query.as_bytes())
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            if let Some(after) = q.get("continuation-token") {
                keys.retain(|k| k > after);
            }
            let n = page_size.unwrap_or(usize::MAX);
            let truncated = keys.len() > n;
            keys.truncate(n);
            let contents: String = keys
                .iter()
                .map(|k| format!("<Contents><Key>{k}</Key></Contents>"))
                .collect();
            let next = match (truncated && !no_token, keys.last()) {
                (true, Some(k)) => format!("<NextContinuationToken>{k}</NextContinuationToken>"),
                _ => String::new(),
            };
            xml(
                200,
                format!("<ListBucketResult><IsTruncated>{truncated}</IsTruncated>{next}{contents}</ListBucketResult>"),
            )
        }
        ("DELETE", false, Some(object)) => {
            let Some(b) = existing else {
                return s3_error(404, "NoSuchBucket");
            };
            b.delete(&object).await.unwrap();
            reply(204, &[], "")
        }
        ("DELETE", false, None) => {
            let Some(b) = existing else {
                return s3_error(404, "NoSuchBucket");
            };
            if !b.list_keys("").await.unwrap().is_empty() {
                return s3_error(409, "BucketNotEmpty");
            }
            c.buckets.lock().unwrap().remove(&bucket);
            reply(204, &[], "")
        }
        _ => s3_error(400, "NotImplemented"),
    }
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("k={}", s.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.to_string())
        .unwrap_or_default()
}

async fn iam_handle(
    s: &Arc<Mutex<TigrisState>>,
    c: &Arc<Cloud>,
    req: Request<Body>,
) -> Response<Body> {
    let call = read_call(req).await;
    s.lock().unwrap().calls.push(call.clone());
    match credential(&call) {
        Some((id, scope)) if id == TIGRIS_ADMIN_ID && scope == "auto/iam" => {}
        _ => return iam_error(403, "AccessDenied"),
    }
    let f = form(&call.body);
    let action = f.get("Action").cloned().unwrap_or_default();
    if let Some((status, code)) = take_fail(s, &action) {
        return iam_error(status, &code);
    }
    let resp = iam_route(s, c, &call, &f, &action);
    if take_crash(s, &action) {
        return lost();
    }
    resp
}

fn iam_route(
    s: &Arc<Mutex<TigrisState>>,
    c: &Arc<Cloud>,
    call: &Call,
    f: &BTreeMap<String, String>,
    action: &str,
) -> Response<Body> {
    let mut st = s.lock().unwrap();
    let get = |k: &str| f.get(k).cloned().unwrap_or_default();
    match action {
        "CreateAccessKey" => {
            st.next += 1;
            let id = format!("tid_{:04}", st.next);
            let secret = format!("tsec_{:04}", st.next);
            let asked = call.header("x-tigris-access-key-scope");
            if let Some(a) = &asked {
                if a != "standard" && a != "no_default_allow" {
                    return iam_error(400, "InvalidInput");
                }
            }
            let scope = asked.clone().unwrap_or("standard".into());
            c.keys.lock().unwrap().insert(
                id.clone(),
                MockKey {
                    name: get("UserName"),
                    secret: secret.clone(),
                    scope: Some(scope.clone()),
                    buckets: vec![],
                    admin: false,
                },
            );
            let echo = st.echo_scope.clone().unwrap_or(scope);
            reply(
                200,
                &[
                    ("content-type", "application/xml".into()),
                    ("x-tigris-access-key-scope", echo),
                ],
                format!(
                    "<CreateAccessKeyResponse><CreateAccessKeyResult><AccessKey><UserName>{}</UserName><AccessKeyId>{id}</AccessKeyId><Status>Active</Status><SecretAccessKey>{secret}</SecretAccessKey></AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>",
                    get("UserName")
                ),
            )
        }
        "CreatePolicy" => {
            let name = get("PolicyName");
            let doc = get("PolicyDocument");
            let arn = format!("arn:aws:iam::org:policy/{name}");
            if st.policies.contains_key(&arn) {
                return iam_error(409, "EntityAlreadyExists");
            }
            let v: serde_json::Value = serde_json::from_str(&doc).unwrap_or_default();
            let mut buckets = Vec::new();
            for stmt in v["Statement"].as_array().cloned().unwrap_or_default() {
                for r in stmt["Resource"].as_array().cloned().unwrap_or_default() {
                    let r = r.as_str().unwrap_or_default();
                    let Some(rest) = r.strip_prefix("arn:aws:s3:::") else {
                        return iam_error(400, "MalformedPolicyDocument");
                    };
                    let b = rest.split('/').next().unwrap_or_default().to_string();
                    if b.contains('*') || !c.buckets.lock().unwrap().contains_key(&b) {
                        return iam_error(400, "MalformedPolicyDocument");
                    }
                    if !buckets.contains(&b) {
                        buckets.push(b);
                    }
                }
            }
            st.policies
                .insert(arn.clone(), (name.clone(), doc, buckets));
            xml(
                200,
                format!("<CreatePolicyResponse><CreatePolicyResult><Policy><PolicyName>{name}</PolicyName><Arn>{arn}</Arn></Policy></CreatePolicyResult></CreatePolicyResponse>"),
            )
        }
        "AttachUserPolicy" => {
            let (id, arn) = (get("UserName"), get("PolicyArn"));
            let Some((_, _, buckets)) = st.policies.get(&arn).cloned() else {
                return iam_error(404, "NoSuchEntity");
            };
            let mut keys = c.keys.lock().unwrap();
            let Some(k) = keys.get_mut(&id) else {
                return iam_error(404, "NoSuchEntity");
            };
            for b in buckets {
                if !k.buckets.contains(&b) {
                    k.buckets.push(b);
                }
            }
            st.attached.entry(id).or_default().push(arn);
            xml(200, "<AttachUserPolicyResponse/>".into())
        }
        "DetachUserPolicy" => {
            let (id, arn) = (get("UserName"), get("PolicyArn"));
            let had = st
                .attached
                .get_mut(&id)
                .map(|v| {
                    let n = v.len();
                    v.retain(|a| a != &arn);
                    n != v.len()
                })
                .unwrap_or(false);
            if !had {
                return iam_error(404, "NoSuchEntity");
            }
            if let Some((_, _, buckets)) = st.policies.get(&arn) {
                if let Some(k) = c.keys.lock().unwrap().get_mut(&id) {
                    k.buckets.retain(|b| !buckets.contains(b));
                }
            }
            xml(200, "<DetachUserPolicyResponse/>".into())
        }
        "DeletePolicy" => match st.policies.remove(&get("PolicyArn")) {
            Some(_) => xml(200, "<DeletePolicyResponse/>".into()),
            None => iam_error(404, "NoSuchEntity"),
        },
        "DeleteAccessKey" => match c.keys.lock().unwrap().remove(&get("AccessKeyId")) {
            Some(_) => {
                st.attached.remove(&get("AccessKeyId"));
                xml(200, "<DeleteAccessKeyResponse/>".into())
            }
            None => iam_error(404, "NoSuchEntity"),
        },
        "ListAccessKeys" => {
            let members: String = c
                .keys
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, k)| !k.admin)
                .map(|(id, k)| {
                    format!(
                        "<member><UserName>{}</UserName><AccessKeyId>{id}</AccessKeyId><Status>Active</Status></member>",
                        k.name
                    )
                })
                .collect();
            xml(
                200,
                format!("<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata>{members}</AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>"),
            )
        }
        "ListPolicies" => {
            let members: String = st
                .policies
                .iter()
                .map(|(arn, (name, _, _))| {
                    format!("<member><PolicyName>{name}</PolicyName><Arn>{arn}</Arn></member>")
                })
                .collect();
            xml(
                200,
                format!("<ListPoliciesResponse><ListPoliciesResult><Policies>{members}</Policies></ListPoliciesResult></ListPoliciesResponse>"),
            )
        }
        _ => iam_error(400, "InvalidAction"),
    }
}
